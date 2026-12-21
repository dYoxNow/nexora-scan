use super::*;
use crate::{
    correlate::correlate,
    domain::now,
    model::{PortState, ScanStatus, Source},
    scan::{
        Recorder, ScanHandle,
        api::Mac,
        arp,
        events::{Phase, ScanEvent, Stage, Warning},
        plan::{Ipv6Evidence, ScanPlan, ScopeSummary, card_prefixes, source_prefix},
        tcp,
    },
};
use std::{collections::VecDeque, net::IpAddr, time::Instant};

#[derive(Default)]
pub(super) struct AdapterWatch {
    show_down: bool,
    pub last_name: Option<String>,
    missing: Option<String>,
    next: Option<Instant>,
    pending: Option<std::sync::mpsc::Receiver<Result<Vec<Adapter>>>>,
    manual: bool,
    feedback: Option<(bool, f64)>,
}

pub(super) struct Found {
    pub ip: IpAddr,
    pub mac: Option<Mac>,
    pub via: Source,
    pub open: Vec<(u16, String)>,
}

pub(super) struct Live {
    pub handle: ScanHandle,
    pub recorder: Recorder,
    pub started: Instant,
    pub targets: usize,
    pub phase: Phase,
    pub done: usize,
    pub total: usize,
    pub found: Vec<Found>,
    pub notes: Vec<String>,
    pub rate: f32,
    progress: f32,
    tcp_planned: bool,
    tcp_ping: bool,
    late_pass: bool,
    last_advance: Instant,
    waiting_reported: bool,
    ot_tcp: Vec<&'static str>,
    ports: Vec<u16>,
    sample: (Instant, u64),
    /// Faza wykrywania zakończona (hosty widoczne przed końcem skanu).
    pub discovered: bool,
    /// Początek fazy 2 (porty i usługi), do szacowania pozostałego czasu.
    pub phase2: Option<Instant>,
}

impl Live {
    /// Postęp całego skanu: wykrywanie 0–40%, porty i usługi 40–92%, zapytania UDP do końca.
    pub fn overall(&self) -> f32 {
        self.progress
    }

    fn update_progress(&mut self) {
        let f = if self.total > 0 {
            (self.done as f32 / self.total as f32).clamp(0., 1.)
        } else {
            0.
        };
        let (from, to) = match self.phase {
            // The same phase emits independent counters, each starting at one.
            Phase::Discovery if self.discovered => (0.86, 0.90),
            Phase::Discovery if self.tcp_ping => (0.20, 0.40),
            Phase::Discovery if self.tcp_planned => (0., 0.20),
            Phase::Discovery => (0., 0.4),
            Phase::Ports if self.late_pass => (0.90, 0.92),
            Phase::Ports if self.tcp_planned => (0.40, 0.86),
            Phase::Ports => (0.4, 0.92),
            Phase::Services => (0.92, 0.99),
        };
        self.progress = self.progress.max(from + (to - from) * f);
    }

    fn reset_counter(&mut self, phase: Phase, total: usize) {
        self.phase = phase;
        self.total = total;
        self.done = 0;
        self.last_advance = Instant::now();
        self.waiting_reported = false;
        self.update_progress();
    }

    fn report_count(&mut self, phase: Phase, done: usize, total: usize, term: &mut Terminal) {
        if self.phase != phase || self.total != total {
            self.reset_counter(phase, total);
        }
        // Workers can enqueue adjacent counters out of order.
        let previous = self.done;
        self.done = self.done.max(done.min(total));
        if self.done == previous {
            return;
        }
        self.last_advance = Instant::now();
        self.waiting_reported = false;
        self.update_progress();
        if self.tcp_ping
            && (previous == 0
                || self.done == total
                || previous.saturating_mul(10) / total < self.done.saturating_mul(10) / total)
        {
            term.progress_note(format!("TCP · sprawdzono {}/{total} adresów", self.done));
        }
    }

    fn report_wait(&mut self, term: &mut Terminal) {
        if self.tcp_ping
            && self.done < self.total
            && !self.waiting_reported
            && self.last_advance.elapsed().as_secs() >= 15
        {
            term.progress_note(format!(
                "TCP · {}/{} adresów · od 15 s bez nowego wyniku",
                self.done, self.total
            ));
            self.waiting_reported = true;
        }
    }

    pub(super) fn activity(&self) -> String {
        let mut label = self.phase_label().to_owned();
        if self.total > 0 {
            label.push_str(&format!("  {}/{}", self.done, self.total));
            if self.tcp_ping && self.done < self.total {
                let seconds = self.last_advance.elapsed().as_secs();
                if seconds >= 5 {
                    label.push_str(&format!("  ·  bez zmian {seconds} s"));
                }
            }
        }
        label
    }

    /// Pozostały czas fazy 2 w minutach, z rzeczywistego tempa (E3).
    pub fn remaining_minutes(&self) -> Option<u64> {
        let since = self.phase2?.elapsed().as_secs_f32();
        if self.phase != Phase::Ports || self.done == 0 || self.total <= self.done {
            return None;
        }
        let per = since / self.done as f32;
        Some(((per * (self.total - self.done) as f32) / 60.).ceil() as u64)
    }

    /// Linia stanu fazy 2: „Faza 2: porty i usługi · ~N min”.
    pub fn phase2_line(&self) -> String {
        match self.remaining_minutes() {
            Some(m) => format!("Faza 2: porty i usługi · ~{} min", m.max(1)),
            None => "Faza 2: porty i usługi · szacuję czas…".into(),
        }
    }

    pub fn phase_label(&self) -> &'static str {
        match self.phase {
            Phase::Discovery if self.tcp_ping => "Wykrywanie TCP",
            Phase::Discovery if self.discovered => "Ponowna weryfikacja",
            Phase::Discovery => "Wykrywanie hostów",
            Phase::Ports => "Porty i usługi",
            Phase::Services => "Zapytania UDP",
        }
    }
}

fn range_field<'t>(text: &'t mut String, width: f32, hint: &str) -> egui::TextEdit<'t> {
    egui::TextEdit::singleline(text)
        .min_size(egui::vec2(0., theme::FIELD_H))
        .font(egui::TextStyle::Monospace)
        .desired_width(width)
        .margin(Margin::symmetric(8, 7))
        .hint_text(hint.to_owned())
}

/// Pierwszy i ostatni adres hosta pierwszego prefiksu IPv4 z pola maski.
pub(super) fn span_of(range: &str) -> Option<(std::net::Ipv4Addr, std::net::Ipv4Addr)> {
    let first = range
        .split([',', ';', '\n'])
        .map(str::trim)
        .find(|s| !s.is_empty())?;
    if let Some((a, b)) = first.split_once('-') {
        return Some((a.trim().parse().ok()?, b.trim().parse().ok()?));
    }
    let net: ipnet::Ipv4Net = first.parse().ok()?;
    if net.prefix_len() <= 30 {
        let lo = u32::from(net.network()) + 1;
        let hi = u32::from(net.broadcast()) - 1;
        Some((lo.into(), hi.into()))
    } else {
        Some((net.network(), net.broadcast()))
    }
}

#[derive(Clone)]
pub(super) struct Summary {
    pub status: ScanStatus,
    pub hosts: usize,
    pub open: usize,
    pub seconds: u64,
}

/// Profil widoczny dla użytkownika. „Własny” pozwala wybrać tempo i listę portów.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Preset {
    Ot,
    It,
    Custom,
}

impl Preset {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ot => "OT",
            Self::It => "IT",
            Self::Custom => "Własny",
        }
    }
    fn key(self) -> &'static str {
        match self {
            Self::Ot => "ot",
            Self::It => "it",
            Self::Custom => "custom",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) enum Tone {
    Prompt,
    Info,
    Good,
    Open,
    Quiet,
    Warn,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Line {
    time: String,
    tone: Tone,
    text: String,
    /// Wiersz szczegółowy (port filtrowany, usługa zamknięta): tylko w trybie Verbose.
    verbose: bool,
}

/// Dziennik w stylu terminala: komendy wykonywane przez Nexorę i ich wyniki na żywo.
pub(super) struct Terminal {
    active: Option<Command>,
    parallel: Option<Command>,
    lines: VecDeque<Line>,
    pub prompt: String,
    /// Pokazuj także wiersze szczegółowe.
    pub verbose: bool,
    /// Licznik zmian dziennika i jego wartość przy ostatnim zapisie w projekcie.
    pub changes: u64,
    pub saved: u64,
}

impl Default for Terminal {
    fn default() -> Self {
        let mut t = Self {
            active: None,
            parallel: None,
            lines: VecDeque::new(),
            prompt: "nexora-scan".into(),
            verbose: false,
            changes: 0,
            saved: 0,
        };
        t.push(
            Tone::Info,
            format!(
                "Nexora Scan {} · inwentaryzacja sieci OT/IT",
                env!("CARGO_PKG_VERSION")
            ),
        );
        t
    }
}

const TERMINAL_LINES: usize = 6000;

struct Command {
    name: String,
    start: Instant,
    results: usize,
    errors: usize,
    scope: String,
    open: usize,
    filtered: usize,
    lines: usize,
}

impl Command {
    fn summary(&self, stopped: bool) -> (Tone, String) {
        let detail = match self.name.as_str() {
            "tcp-connect" => format!("{} otwartych, {} filtrowanych", self.open, self.filtered),
            "arp-scan" => format!("{} hostów", self.results),
            _ => format!("{} wyników", self.results),
        };
        let status = if stopped { "przerwano, " } else { "" };
        let tone = if stopped || self.errors > 0 {
            Tone::Warn
        } else {
            Tone::Good
        };
        (
            tone,
            format!(
                "└─ {}: {status}{}{detail}, {} błędów, {} s",
                self.name,
                self.scope,
                self.errors,
                self.start.elapsed().as_secs()
            ),
        )
    }
}

fn clock() -> String {
    let local = now() / 1000 + i64::from(crate::domain::offset().whole_seconds());
    let s = local.rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

impl Terminal {
    pub fn push(&mut self, tone: Tone, text: impl Into<String>) {
        self.push_line(tone, text.into(), false, true);
    }
    fn progress_note(&mut self, text: String) {
        self.push_line(Tone::Info, text, false, false);
    }

    /// Wiersz widoczny tylko w trybie Verbose (liczony w podsumowaniu jak inne).
    pub fn push_detail(&mut self, tone: Tone, text: impl Into<String>) {
        self.push_line(tone, text.into(), true, true);
    }

    /// Wiersze widoczne przy bieżącym ustawieniu Verbose.
    fn push_line(&mut self, tone: Tone, text: String, verbose: bool, count: bool) {
        if let Some(cmd) = &mut self.active {
            cmd.lines += 1;
            if count && tone != Tone::Prompt {
                if tone == Tone::Warn {
                    cmd.errors += 1;
                } else if !verbose {
                    cmd.results += 1;
                }
            }
        }
        if self.lines.len() >= TERMINAL_LINES {
            self.lines.pop_front();
        }
        self.changes += 1;
        self.lines.push_back(Line {
            time: clock(),
            tone,
            text,
            verbose,
        });
    }

    /// Komenda z promptem; długie komendy są łamane jak w powłoce, znakiem „\\” na końcu linii.
    pub fn command(&mut self, cmd: impl AsRef<str>) {
        self.finish_command(false);
        self.begin(cmd.as_ref());
    }

    fn begin(&mut self, cmd: &str) {
        let name = cmd.split_whitespace().next().unwrap_or_default();
        self.active = Some(Command {
            name: name.into(),
            start: Instant::now(),
            results: 0,
            errors: 0,
            scope: String::new(),
            open: 0,
            filtered: 0,
            lines: 0,
        });
        let mut lines: Vec<String> = vec![format!("{}:~$", self.prompt)];
        for (i, part) in cmd.split(" --").enumerate() {
            let part = if i == 0 {
                part.to_owned()
            } else {
                format!("--{part}")
            };
            let last = lines.last_mut().expect("line");
            if last.chars().count() + part.chars().count() > 64 && last.len() > 8 {
                last.push_str(" \\");
                lines.push(format!("    {part}"));
            } else {
                last.push(' ');
                last.push_str(&part);
            }
        }
        for line in lines {
            self.push(Tone::Prompt, line);
        }
    }

    // SNMP i OT przebiegają równolegle z fazą główną. Ich blok poprzedza
    // blok główny, żeby najczęstsze zdarzenia TCP dopisywać w O(1).
    fn parallel_command(&mut self, cmd: String) {
        self.finish_command(false);
        self.begin(&cmd);
        self.parallel = self.active.take();
    }

    fn insert_parallel(&mut self, tone: Tone, text: String) {
        self.insert_parallel_line(tone, text, false);
    }

    fn insert_parallel_line(&mut self, tone: Tone, text: String, verbose: bool) {
        let tail = self.active.as_ref().map_or(0, |c| c.lines);
        let index = self.lines.len().saturating_sub(tail);
        if index == 0 && self.lines.len() == TERMINAL_LINES {
            return;
        }
        self.changes += 1;
        self.lines.insert(
            index,
            Line {
                time: clock(),
                tone,
                text,
                verbose,
            },
        );
        if self.lines.len() > TERMINAL_LINES {
            self.lines.pop_front();
        }
    }

    /// Kończy bieżącą komendę własnym podsumowaniem.
    pub(super) fn finish_command(&mut self, stopped: bool) {
        if let Some(cmd) = self.parallel.take() {
            if cmd.results == 0 {
                self.insert_parallel(Tone::Quiet, "Brak odpowiedzi.".into());
            }
            let (tone, text) = cmd.summary(stopped);
            self.insert_parallel(tone, text);
        }
        if let Some(cmd) = self.active.take() {
            if cmd.results == 0 && cmd.errors == 0 {
                self.push(Tone::Quiet, "Brak odpowiedzi.");
            }
            let (tone, text) = cmd.summary(stopped);
            self.push(tone, text);
        }
    }

    fn stage(&mut self, stage: &Stage, ports: &[u16], ot: &[&str]) {
        self.finish_command(false);
        match stage {
            Stage::Multicast => self.begin("discover wsd,ssdp,mdns"),
            Stage::Tcp(hosts) => {
                if !ot.is_empty() {
                    self.parallel_command(format!(
                        "ot-probe {} --ports {} --hosts {hosts}",
                        ot.join(","),
                        ports_arg(ports)
                    ));
                }
                self.begin(&format!(
                    "tcp-connect -p {} --hosts {hosts} --banner",
                    ports_arg(ports)
                ));
                if let Some(cmd) = &mut self.active {
                    cmd.scope = format!("{hosts} hostów × {} portów, ", ports.len());
                }
            }
            Stage::Udp { hosts, probes } => {
                if probes.contains(&"snmp") {
                    self.parallel_command(format!("snmp-get --hosts {hosts}"));
                }
                self.begin(&format!("udp-probe {} --hosts {hosts}", probes.join(",")));
            }
            Stage::Switches(n) => self.begin(&format!("snmp-walk bridge --switches {n}")),
            Stage::Egress => self.begin("egress-test"),
            Stage::TcpPing(n) => self.begin(&format!("tcp-ping --silent {n}")),
            Stage::Dns(n) => self.begin(&format!("dns-ptr --hosts {n}")),
            Stage::Late(n) => self.begin(&format!("icmp-retry --found {n} · tcp-connect")),
        }
    }

    pub(super) fn clear(&mut self) {
        self.lines.clear();
        self.changes += 1;
    }
    pub(super) fn json(&self) -> String {
        serde_json::to_string(&self.lines).unwrap_or_default()
    }

    /// Przywraca dziennik zapisany w projekcie; bez zapisu zaczyna od nowa.
    pub(super) fn restore(&mut self, json: Option<&str>) {
        let lines = json.and_then(|j| serde_json::from_str::<VecDeque<Line>>(j).ok());
        let fresh = Self::default();
        self.active = None;
        self.parallel = None;
        self.lines = match lines {
            Some(mut lines) => {
                while lines.len() > TERMINAL_LINES {
                    lines.pop_front();
                }
                lines
            }
            None => fresh.lines,
        };
        self.changes += 1;
        self.saved = self.changes;
    }

    pub(super) fn text(&self) -> String {
        self.lines
            .iter()
            .filter(|l| self.verbose || !l.verbose)
            .map(|l| {
                format!(
                    "{}  {}{}",
                    l.time,
                    if l.tone == Tone::Warn { "! " } else { "" },
                    l.text
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[cfg(test)]
    pub fn contains(&self, needle: &str) -> bool {
        self.lines.iter().any(|l| l.text.contains(needle))
    }
}

pub(super) fn port_list(profile: Profile) -> String {
    tcp::default_ports(profile)
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn custom_char(c: char) -> bool {
    ot_char(c) || c == '-'
}

pub(super) fn parse_ports(text: &str) -> Result<Vec<u16>> {
    let mut out = BTreeSet::new();
    ensure!(
        text.chars().all(custom_char),
        "Wpisz numery portów lub zakresy oddzielone przecinkami."
    );
    for part in text.split([',', ' ']).filter(|s| !s.trim().is_empty()) {
        let part = part.trim();
        if let Some((a, b)) = part.split_once('-') {
            let (a, b): (u16, u16) = (
                a.trim().parse().context("Błędny port.")?,
                b.trim().parse().context("Błędny port.")?,
            );
            ensure!(a > 0 && a <= b, "Błędny zakres portów {part}.");
            ensure!(b - a < 4096, "Lista przekracza 4096 portów.");
            out.extend(a..=b);
        } else {
            let n: u16 = part.parse().context("Błędny numer portu.")?;
            ensure!(n > 0, "Port 0 jest niedozwolony.");
            out.insert(n);
        }
    }
    ensure!(out.len() <= 4096, "Lista przekracza 4096 portów.");
    Ok(out.into_iter().collect())
}

fn warning_text(w: &Warning, ip: Option<IpAddr>) -> String {
    let at = ip.map(|i| format!("{i}: ")).unwrap_or_default();
    match w {
        Warning::ProxyArp { mac, addresses } => format!(
            "Prawdopodobne proxy ARP: {} odpowiada za {addresses} adresów. Hosty nie zostały scalone.",
            arp::format(mac)
        ),
        Warning::Tarpit => format!(
            "{at}ponad 200 otwartych portów, prawdopodobnie zapora lub tarpit. Dalsze porty pominięto."
        ),
        Warning::NoRoute => "Karta nie ma bramy. Adresy spoza podsieci pominięto.".into(),
        Warning::GatewayUnreachable(gw) => {
            format!("Brama {gw} nie odpowiada na ARP. Adresy za bramą pominięto.")
        }
        Warning::SilentBehindGateway { range, gateway } => format!(
            "{range}: brak odpowiedzi przez bramę {gateway}. Brama może nie znać tej sieci."
        ),
        Warning::Io(e) => format!("{at}{e}"),
    }
}

pub(super) fn status_text(s: ScanStatus) -> &'static str {
    match s {
        ScanStatus::Complete => "Zakończono",
        ScanStatus::Stopped => "Zatrzymano",
        ScanStatus::Interrupted => "Przerwano: utracono połączenie karty",
        ScanStatus::Import => "Import",
    }
}

fn ports_arg(ports: &[u16]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < ports.len() {
        let start = ports[i];
        let mut end = start;
        while i + 1 < ports.len() && ports[i + 1] == end + 1 {
            i += 1;
            end = ports[i];
        }
        out.push(if end > start + 1 {
            format!("{start}-{end}")
        } else if end == start + 1 {
            format!("{start},{end}")
        } else {
            start.to_string()
        });
        i += 1;
    }
    let mut text = out.join(",");
    if text.len() > 90 {
        let cut = text[..90].rfind(',').unwrap_or(90);
        text.truncate(cut);
        text.push_str(",…");
    }
    text
}

const OT_PROBES: [(&str, &str); 13] = [
    ("Modbus TCP", "Identyfikacja urządzenia (funkcja 43/14)"),
    ("SunSpec", "Odczyt znacznika SunS (funkcja 3)"),
    ("Siemens S7", "Odczyt SZL: model i firmware"),
    ("IEC 61850 MMS", "Identify: producent i model"),
    ("OPC UA", "Wiadomość HEL"),
    ("IEC 60870-5-104", "TESTFR act"),
    ("DNP3", "Request Link Status"),
    ("EtherNet/IP", "ListIdentity"),
    ("BACnet/IP", "Who-Is i odczyt obiektu Device"),
    ("Omron FINS", "Odczyt danych kontrolera"),
    ("Niagara Fox", "fox hello"),
    ("KNX/IP", "SEARCH_REQUEST"),
    ("CoAP", "GET /.well-known/core"),
];

fn ot_char(c: char) -> bool {
    c.is_ascii_digit() || matches!(c, ',' | ' ')
}

pub(super) fn parse_ot_ports(text: &str) -> Result<Vec<u16>> {
    ensure!(
        text.chars().all(ot_char),
        "Dozwolone są cyfry, przecinki i spacje."
    );
    let mut ports = BTreeSet::new();
    for token in text.replace(' ', "").split(',').filter(|s| !s.is_empty()) {
        let port = token
            .parse::<u16>()
            .ok()
            .filter(|n| *n > 0)
            .context("Port musi być w zakresie 1–65535.")?;
        ports.insert(port);
    }
    ensure!(
        text.trim().is_empty() || !ports.is_empty(),
        "Wpisz numer portu."
    );
    Ok(ports.into_iter().collect())
}

fn ot_field(ui: &mut Ui, p: &Palette, key: &'static str, text: &mut String, enabled: bool) {
    let default = OtOptions::default_port(key).expect("znany protokół OT");
    let response = ui.add_enabled(
        enabled,
        egui::TextEdit::singleline(text)
            .id_salt(("ot-port", key))
            .desired_width(ui.available_width())
            .min_size(vec2(0., theme::FIELD_H))
            .margin(Margin::ZERO)
            .align(egui::Align2::LEFT_CENTER)
            .hint_text(Text::new(default.to_string()).color(p.muted)),
    );
    if response.changed() {
        text.retain(ot_char);
    }
    if enabled && let Err(e) = parse_ot_ports(text) {
        ui.painter().rect_stroke(
            response.rect,
            4.,
            Stroke::new(1., p.bad),
            egui::StrokeKind::Inside,
        );
        ui.colored_label(p.bad, e.to_string());
    }
}

fn ot_flags(o: &mut OtOptions) -> [&mut bool; 13] {
    [
        &mut o.modbus,
        &mut o.sunspec,
        &mut o.s7,
        &mut o.mms,
        &mut o.opc_ua,
        &mut o.iec104,
        &mut o.dnp3,
        &mut o.enip,
        &mut o.bacnet,
        &mut o.fins,
        &mut o.fox,
        &mut o.knx,
        &mut o.coap,
    ]
}

pub(super) const OT_KEYS: [&str; 13] = [
    "modbus", "sunspec", "s7", "mms", "opc_ua", "iec104", "dnp3", "enip", "bacnet", "fins", "fox",
    "knx", "coap",
];

impl App {
    pub(super) fn load_cards(&mut self) -> Result<()> {
        self.cards_loaded = true;
        self.adapters.pending = None;
        self.adapters.manual = false;
        self.adapters.next = Some(Instant::now() + std::time::Duration::from_secs(3));
        self.update_cards(crate::system::cards()?, true);
        Ok(())
    }

    fn update_cards(&mut self, mut cards: Vec<Adapter>, log: bool) {
        let old = self.cards.get(self.card);
        let reconnecting = old.is_some_and(|c| !c.active());
        let previous = old
            .map(|c| c.guid.clone())
            .or_else(|| self.preferred_card.take());
        let mut selected = previous
            .as_ref()
            .and_then(|g| cards.iter().position(|c| &c.guid == g));
        self.adapters.missing = None;
        if let Some(i) = selected
            && old.is_some()
            && self.card != i
        {
            // Windows sorts by link status. Keep the chosen row stable across reconnects.
            let card = cards.remove(i);
            let at = self.card.min(cards.len());
            cards.insert(at, card);
            selected = Some(at);
        }
        if selected.is_none()
            && let Some(guid) = &previous
            && let Some(name) = old
                .map(|c| c.name.clone())
                .or_else(|| self.adapters.last_name.clone())
        {
            // A removed device can disappear entirely from the Windows snapshot.
            // Keep only its identity, never stale routes or addresses.
            let i = self.card.min(cards.len());
            cards.insert(
                i,
                Adapter {
                    guid: guid.clone(),
                    name,
                    kind: old.map(|c| c.kind.clone()).unwrap_or_default(),
                    status: 6,
                    ..Default::default()
                },
            );
            self.adapters.missing = Some(guid.clone());
            selected = Some(i);
        }
        let same = selected.is_some();
        self.card = selected
            .or_else(|| cards.iter().position(Adapter::active))
            .unwrap_or(usize::MAX);
        self.cards = cards;
        if let Some(c) = self.cards.get(self.card) {
            self.preferred_card = Some(c.guid.clone());
            if !same || log {
                self.term.prompt = format!("nexora-scan@{}", c.name.replace(' ', "-"));
            }
            if !same || ((log || reconnecting) && self.range.trim().is_empty() && c.active()) {
                self.reset_range();
            }
        }
        if !log {
            return;
        }
        if let Some(c) = self.cards.get(self.card) {
            let ip = source_prefix(c)
                .map(|n| n.to_string())
                .unwrap_or_else(|| "brak IPv4".into());
            let gw = if c.gateways.is_empty() {
                "brak bramy".to_owned()
            } else {
                format!("brama {}", c.gateways.join(", "))
            };
            self.term.push(
                Tone::Info,
                format!("Karta {} · {} · {ip} · {gw}", c.name, c.description),
            );
        } else {
            self.term.push(
                Tone::Warn,
                "Nie znaleziono połączonych kart sieciowych.".to_owned(),
            );
        }
    }

    fn request_cards(&mut self, ctx: &egui::Context, manual: bool) {
        self.adapters.manual |= manual;
        if self.adapters.pending.is_some() {
            return;
        }
        let (send, recv) = std::sync::mpsc::channel();
        self.adapters.pending = Some(recv);
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = crate::system::cards();
            if send.send(result).is_ok() {
                ctx.request_repaint();
            }
        });
    }

    pub(super) fn poll_cards(&mut self, ctx: &egui::Context) {
        if cfg!(test) || !self.cards_loaded {
            return;
        }
        use std::{sync::mpsc::TryRecvError, time::Duration};
        if let Some(rx) = &self.adapters.pending {
            let result = match rx.try_recv() {
                Ok(v) => v,
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_secs(1));
                    return;
                }
                Err(TryRecvError::Disconnected) => Err(anyhow::anyhow!("Przerwano odczyt kart.")),
            };
            self.adapters.pending = None;
            let manual = std::mem::take(&mut self.adapters.manual);
            if manual {
                self.adapters.feedback = Some((result.is_ok(), ctx.input(|i| i.time)));
            }
            match result {
                Ok(cards) => self.update_cards(cards, manual),
                Err(e) => {
                    if manual {
                        self.message = format!("Błąd odświeżania kart. {e}");
                    }
                }
            }
            self.adapters.next = Some(Instant::now() + Duration::from_secs(3));
        }
        if let Some(next) = self.adapters.next
            && next > Instant::now()
        {
            ctx.request_repaint_after(next.saturating_duration_since(Instant::now()));
        } else {
            self.request_cards(ctx, false);
        }
    }

    fn visible_cards(&self) -> Vec<usize> {
        self.cards
            .iter()
            .enumerate()
            .filter_map(|(i, c)| {
                (i == self.card
                    || c.active()
                    || (self.adapters.show_down && self.adapters.missing.as_ref() != Some(&c.guid)))
                .then_some(i)
            })
            .collect()
    }

    pub(super) fn reset_range(&mut self) {
        self.range = self
            .cards
            .get(self.card)
            .map(ScanPlan::from_adapter)
            .map(|p| p.ranges.join(", "))
            .unwrap_or_default();
        self.fill_span();
    }

    /// Wypełnia pola „od” i „do” pierwszym prefiksem z pola maski (bez adresu sieci i rozgłoszenia).
    fn fill_span(&mut self) {
        if let Some((from, to)) = span_of(&self.range) {
            self.range_from = from.to_string();
            self.range_to = to.to_string();
        }
    }

    /// Zakresy przekazywane do silnika, zależnie od trybu „maska” albo „od–do”.
    pub(super) fn ranges(&self) -> std::result::Result<Vec<String>, String> {
        if !self.span {
            return Ok(self
                .range
                .split([',', ';', '\n'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect());
        }
        let parse = |s: &str, what: &str| {
            s.trim()
                .parse::<std::net::Ipv4Addr>()
                .map_err(|_| format!("Podaj poprawny adres IPv4 w polu „{what}”."))
        };
        let from = parse(&self.range_from, "od")?;
        let to = parse(&self.range_to, "do")?;
        if from > to {
            return Err("Adres „od” jest wyższy niż adres „do”.".into());
        }
        Ok(vec![format!("{from}-{to}")])
    }

    pub(super) fn set_preset(&mut self, preset: Preset) {
        self.preset = preset;
        match preset {
            Preset::Ot => self.profile = Profile::OtSafe,
            Preset::It => self.profile = Profile::ItStandard,
            Preset::Custom => self.profile = Profile::Custom(self.custom),
        }
    }

    pub(super) fn settings_json(&self) -> String {
        let tempo = match self.profile {
            Profile::Custom(_) => "custom",
            Profile::OtSafe => "ot",
            Profile::ItStandard => "it",
            Profile::PassiveOnly => "passive",
        };
        serde_json::json!({
            "range": self.range,
            "span": self.span,
            "from": self.range_from,
            "to": self.range_to,
            "preset": self.preset.key(),
            "tempo": tempo,
            "custom": [self.custom.per_second as usize,self.custom.hosts,self.custom.per_host],
            "ports": self.ports,
            "ot_ports": self.ot_ports.iter().filter(|(_,v)| !v.is_empty()).collect::<BTreeMap<_,_>>(),
            "assume_up": self.assume_up,
            "snmp": self.snmp,
            "egress": self.egress,
            "profile_id": self.profiles.id,
            "udp": self.profiles.udp_ports,
            "tcp_ping": self.profiles.tcp_ping,
            "dns_names": self.profiles.dns_names,
            "legacy_tls": self.profiles.legacy_tls,
            "separation": self.profiles.separation,
            "snmp_v1": self.profiles.snmp_v1,
            "snmp_v3": self.profiles.snmp_v3,
        })
        .to_string()
    }

    pub(super) fn restore_settings(&mut self, json: &str) {
        self.ot = OtOptions::default();
        self.ot_ports.clear();
        let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
            return;
        };
        if let Some(r) = v["range"].as_str().filter(|r| !r.trim().is_empty()) {
            self.range = r.to_owned();
        }
        self.span = v["span"].as_bool().unwrap_or(false);
        if let (Some(f), Some(t)) = (v["from"].as_str(), v["to"].as_str()) {
            self.range_from = f.to_owned();
            self.range_to = t.to_owned();
        }
        if self.range_from.trim().is_empty() {
            self.fill_span();
        }
        self.profile = match v["tempo"].as_str() {
            Some("it") => Profile::ItStandard,
            Some("passive") => Profile::PassiveOnly,
            _ => Profile::OtSafe,
        };
        self.preset = match v["preset"].as_str() {
            Some("it") => Preset::It,
            Some("custom") => Preset::Custom,
            _ => Preset::Ot,
        };
        let legacy = if self.profile == Profile::ItStandard {
            Profile::ItStandard
        } else {
            Profile::OtSafe
        };
        self.custom = serde_json::from_value::<(u32, usize, usize)>(v["custom"].clone())
            .map(|(per_second, hosts, per_host)| crate::scan::rate::Limits {
                per_second,
                hosts,
                per_host,
            })
            .unwrap_or_else(|_| legacy.limits())
            .bounded();
        self.ports = v["ports"]
            .as_str()
            .filter(|s| !s.trim().is_empty() || v["custom"].is_array())
            .map(str::to_owned)
            .unwrap_or_else(|| port_list(legacy));
        // Old passive configurations must never opt into sending traffic on load.
        if self.profile == Profile::PassiveOnly || v["listen"].as_bool() == Some(true) {
            self.profile = Profile::PassiveOnly;
        } else {
            self.set_preset(self.preset);
        }
        self.assume_up = v["assume_up"].as_bool().unwrap_or(false);
        self.snmp = v["snmp"].as_bool().unwrap_or(true);
        for key in OT_KEYS {
            if let Some(text) = v["ot_ports"][key].as_str() {
                self.ot_ports.insert(key.into(), text.to_owned());
            }
        }
        if let Some(value) = v["egress"].as_bool() {
            self.egress = value;
        }
        let pr = &mut self.profiles;
        pr.udp_ports = v["udp"].as_str().unwrap_or_default().to_owned();
        pr.tcp_ping = v["tcp_ping"].as_bool().unwrap_or(true);
        pr.dns_names = v["dns_names"].as_bool().unwrap_or(true);
        pr.legacy_tls = v["legacy_tls"]
            .as_bool()
            .unwrap_or(self.preset == Preset::It);
        pr.snmp_v1 = v["snmp_v1"].as_bool().unwrap_or(false);
        pr.snmp_v3 = v["snmp_v3"].as_bool().unwrap_or(false);
        pr.separation = v["separation"]
            .as_bool()
            .unwrap_or(self.preset == Preset::It);
        let id = v["profile_id"].as_str().unwrap_or_default();
        pr.id = if pr.list.iter().any(|p| p.id == id) {
            id.to_owned()
        } else {
            match self.preset {
                Preset::Ot => crate::scan::profiles::OT.into(),
                Preset::It => crate::scan::profiles::IT.into(),
                Preset::Custom => crate::scan::profiles::UNSAVED.into(),
            }
        };
    }

    fn evidence(&self, card: &Adapter, ipv6: bool) -> Ipv6Evidence {
        let mut evidence = Ipv6Evidence {
            iface_guid: card.guid.clone(),
            iface_luid: card.luid,
            ..Default::default()
        };
        if ipv6 && let Ok(rows) = crate::system::neighbors(card.luid) {
            for (ip, _) in rows {
                if let IpAddr::V6(v6) = ip {
                    evidence.neighbors.insert(v6);
                }
            }
        }
        evidence
    }

    pub(super) fn plan(&self) -> Result<(ScanPlan, Adapter, Ipv6Evidence)> {
        let card = self
            .cards
            .get(self.card)
            .cloned()
            .context("Wybierz kartę sieciową.")?;
        ensure!(card.active(), "Wybrana karta jest rozłączona.");
        let mut plan = ScanPlan::from_adapter(&card);
        plan.ranges = self.ranges().map_err(anyhow::Error::msg)?;
        plan.profile = self.profile;
        plan.ot = if self.profile == Profile::PassiveOnly {
            OtOptions::default()
        } else {
            let mut options = self.ot.clone();
            let mut ports = BTreeMap::new();
            for ((key, (name, _)), enabled) in OT_KEYS
                .into_iter()
                .zip(OT_PROBES)
                .zip(ot_flags(&mut options))
            {
                if *enabled && let Some(text) = self.ot_ports.get(key) {
                    let values = parse_ot_ports(text).with_context(|| name.to_owned())?;
                    if !values.is_empty() {
                        ports.insert(key, values);
                    }
                }
            }
            options.ports = ports;
            options
        };
        plan.assume_up = self.assume_up;
        plan.confirmed_large = true;
        plan.tcp_ports = if self.preset == Preset::Custom {
            parse_ports(&self.ports)?
        } else {
            vec![]
        };
        let communities: Vec<String> = self
            .community
            .split([',', ';'])
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(str::to_owned)
            .collect();
        ensure!(
            communities.len() <= crate::scan::plan::MAX_COMMUNITIES,
            "Najwyżej {} community SNMP.",
            crate::scan::plan::MAX_COMMUNITIES
        );
        let v3 = self.profiles.credentials();
        if self.snmp
            && let Some(c) = &v3
        {
            c.validate().map_err(|e| anyhow::anyhow!(e))?;
        }
        plan.snmp = crate::scan::plan::Snmp {
            enabled: self.snmp,
            communities: if communities.is_empty() {
                vec!["public".into()]
            } else {
                communities
            },
            versions: self.profiles.versions(),
            v3,
        };
        plan.egress = self.egress && self.profile != Profile::PassiveOnly;
        plan.tcp_ping = self.profiles.tcp_ping;
        plan.dns_names = self.profiles.dns_names;
        plan.legacy_tls = self.profiles.legacy_tls;
        plan.udp_ports = super::profiles::parse_udp(&self.profiles.udp_ports)?;
        plan.ipv6_neighbors = true;
        if let Some(ip) = self.full_tcp {
            plan.ranges = vec![ip.to_string()];
            plan.full_tcp = vec![ip];
            plan.assume_up = true;
        }
        let ipv6 = plan.ranges.iter().any(|r| r.contains(':'));
        let evidence = self.evidence(&card, ipv6);
        Ok((plan, card, evidence))
    }

    pub(super) fn scope(&self) -> Result<ScopeSummary> {
        let (plan, card, evidence) = self.plan()?;
        plan.validate(&card, &evidence)
    }

    /// Czy można teraz uruchomić skan; w razie przeszkody zwraca jej opis.
    fn scan_project(&self) -> std::result::Result<(), String> {
        if self.project.db.is_none() || self.project.path.as_os_str().is_empty() {
            return Err("Utwórz lub otwórz projekt przed skanowaniem.".into());
        }
        if self.project.locked() {
            return Err("Projekt jest tylko do odczytu.".into());
        }
        if self.pending.is_some() {
            return Err("Najpierw zapisz kopię projektu.".into());
        }
        Ok(())
    }
    pub(super) fn can_scan(&self) -> std::result::Result<(), String> {
        self.scan_project()?;
        let Some(card) = self.cards.get(self.card) else {
            return Err("Brak połączonej karty sieciowej.".into());
        };
        if !card.active() {
            return Err("Wybrana karta jest rozłączona.".into());
        }
        if self.profile == Profile::PassiveOnly {
            return Err("Wybierz profil. Poprzedni tryb nie jest już obsługiwany.".into());
        }
        self.scope().map(|_| ()).map_err(|e| format!("{e:#}"))
    }

    pub(super) fn start_scan(&mut self) -> Result<()> {
        ensure!(
            self.profile != Profile::PassiveOnly,
            "Wybierz profil przed rozpoczęciem."
        );
        ensure!(!self.busy(), "Skan już trwa.");
        self.scan_project().map_err(anyhow::Error::msg)?;
        ensure!(
            self.cards.get(self.card).is_some_and(Adapter::active),
            "Wybierz połączoną kartę sieciową."
        );
        if self.consent_needed() {
            self.segment.consent_dialog = true;
            return Ok(());
        }
        let planned = self.plan();
        self.full_tcp = None;
        let (mut plan, card, evidence) = planned?;
        let routes = self.route_status(&card, &plan.ranges);
        let (reachable, skipped) = crate::scan::route::split(&routes, &plan.ranges);
        ensure!(
            !reachable.is_empty(),
            "Żaden zakres nie jest osiągalny z tej karty. Wybierz inną kartę albo zakres."
        );
        for r in &skipped {
            self.term.push(
                Tone::Warn,
                format!("uwaga  {r}: brak trasy z tej karty, zakres pominięty"),
            );
        }
        plan.ranges = reachable;
        self.segment.skipped = skipped;
        let api: Arc<dyn crate::scan::api::NetApi> = Arc::new(crate::system::WindowsNet);
        let handle = match crate::scan::start(api, &plan, &card, &evidence) {
            Ok(h) => h,
            Err(e) => {
                self.term.push(Tone::Warn, format!("Błąd: {e:#}"));
                return Err(e);
            }
        };
        let limits = plan.profile.limits();
        let mut cmd = format!(
            "nexora-scan --iface {} --range {} --profile {} --rate {}/s --hosts {}",
            card.name.replace(' ', "-"),
            plan.ranges.join(","),
            profile_label(plan.profile)
                .split_whitespace()
                .next()
                .unwrap_or("OT")
                .to_lowercase(),
            limits.per_second,
            limits.hosts
        );
        if plan.assume_up {
            cmd.push_str(" --assume-up");
        }
        if plan.snmp.enabled {
            cmd.push_str(" --snmp-get");
        }
        let probes: Vec<&str> = {
            let mut ot = plan.ot.clone();
            OT_KEYS
                .iter()
                .zip(ot_flags(&mut ot))
                .filter(|(_, f)| **f)
                .map(|(k, _)| *k)
                .collect()
        };
        if !probes.is_empty() {
            cmd.push_str(&format!(" --ot {}", probes.join(",")));
        }
        if plan.egress {
            cmd.push_str(" --egress");
        }
        if !plan.full_tcp.is_empty() {
            cmd.push_str(" --tcp-all");
        }
        self.term.push(Tone::Quiet, String::new());
        self.term.command(cmd);
        let mut scan = Scan::new(now(), ScanStatus::Interrupted);
        scan.iface_guid.clone_from(&card.guid);
        scan.iface_name = format!("{} · {}", card.name, card.description);
        scan.local_ip = source_prefix(&card)
            .map(|p| p.addr().to_string())
            .unwrap_or_default();
        scan.ranges.clone_from(&plan.ranges);
        self.profiles.running = self.current_profile().ok();
        scan.profile = match &self.profiles.running {
            Some(p) if !p.builtin && p.id != crate::scan::profiles::UNSAVED => p.name.clone(),
            _ => profile_label(plan.profile).into(),
        };
        for (k, v) in [
            ("assume_up", plan.assume_up),
            ("modbus", plan.ot.modbus),
            ("sunspec", plan.ot.sunspec),
            ("s7", plan.ot.s7),
            ("mms", plan.ot.mms),
            ("opc_ua", plan.ot.opc_ua),
            ("iec104", plan.ot.iec104),
            ("dnp3", plan.ot.dnp3),
            ("enip", plan.ot.enip),
            ("bacnet", plan.ot.bacnet),
            ("fins", plan.ot.fins),
            ("fox", plan.ot.fox),
            ("knx", plan.ot.knx),
            ("coap", plan.ot.coap),
        ] {
            scan.flags.insert(k.into(), v);
        }
        for port in &plan.tcp_ports {
            scan.flags.insert(format!("tcp/{port}"), true);
        }
        let mut recorder = Recorder::new(scan);
        let prefixes = card_prefixes(&card);
        let mut found = Vec::new();
        if let Ok(rows) = crate::system::neighbors(card.luid) {
            let mut seen = BTreeSet::new();
            let at = now();
            for (ip, mac) in rows {
                if let (IpAddr::V6(_), Some(mac)) = (ip, mac) {
                    recorder.v6_macs.insert(ip, mac);
                }
                let inside = match ip {
                    IpAddr::V4(v4) => prefixes.iter().any(|n| n.contains(&v4)),
                    IpAddr::V6(_) => false,
                };
                if !inside || card.owns(&ip.to_string()) || !seen.insert(ip) {
                    continue;
                }
                recorder.push(&ScanEvent::HostUp {
                    ip,
                    mac,
                    via: Source::Windows,
                    ttl: None,
                    gateway: None,
                    rtt_ms: None,
                    attempts: None,
                    late: false,
                    at,
                });
                self.term.push(
                    Tone::Good,
                    format!(
                        "host   {:<15}  {}  tablica ARP Windows",
                        ip.to_string(),
                        mac.map(|m| arp::format(&m)).unwrap_or_else(|| "—".into())
                    ),
                );
                found.push(Found {
                    ip,
                    mac,
                    via: Source::Windows,
                    open: vec![],
                });
            }
        }
        self.live = Some(Live {
            handle,
            recorder,
            started: Instant::now(),
            targets: 0,
            phase: Phase::Discovery,
            done: 0,
            total: 0,
            found,
            notes: vec![],
            rate: 0.,
            progress: 0.,
            tcp_planned: plan.tcp_ping && !plan.assume_up,
            tcp_ping: false,
            late_pass: false,
            last_advance: Instant::now(),
            waiting_reported: false,
            ot_tcp: probes
                .into_iter()
                .filter(|k| plan.identify && !matches!(*k, "bacnet" | "fins" | "knx" | "coap"))
                .collect(),
            ports: vec![],
            sample: (Instant::now(), 0),
            discovered: false,
            phase2: None,
        });
        self.last = None;
        self.message.clear();
        Ok(())
    }

    pub(super) fn poll_scan(&mut self, ctx: &egui::Context) {
        let Some(live) = self.live.as_mut() else {
            return;
        };
        let term = &mut self.term;
        ctx.request_repaint_after(std::time::Duration::from_millis(100));
        let mut finished = None;
        for _ in 0..2000 {
            let Ok(event) = live.handle.events.try_recv() else {
                break;
            };
            live.recorder.push(&event);
            match &event {
                ScanEvent::Started {
                    targets,
                    skipped,
                    ports,
                    ..
                } => {
                    live.targets = *targets;
                    live.ports.clone_from(ports);
                    term.push(
                        Tone::Info,
                        format!(
                            "cel: {targets} adresów, {skipped} pominiętych, {} portów TCP",
                            ports.len()
                        ),
                    );
                    if *targets > 0 {
                        term.command(format!("arp-scan --icmp --targets {targets}"));
                        if let Some(cmd) = &mut term.active {
                            cmd.scope = format!("{targets} adresów, ");
                        }
                    }
                }
                ScanEvent::Stage(stage) => {
                    term.stage(stage, &live.ports, &live.ot_tcp);
                    live.tcp_ping = matches!(stage, Stage::TcpPing(_));
                    match stage {
                        Stage::TcpPing(n) => {
                            live.reset_counter(Phase::Discovery, *n);
                            term.progress_note(format!(
                                "TCP · sprawdzanie {n} adresów bez wcześniejszej odpowiedzi"
                            ));
                        }
                        Stage::Tcp(n) | Stage::Late(n) => {
                            live.late_pass = matches!(stage, Stage::Late(_));
                            live.reset_counter(Phase::Ports, *n);
                        }
                        Stage::Udp { hosts, .. } => live.reset_counter(Phase::Services, *hosts),
                        _ => {
                            live.done = 0;
                            live.total = 0;
                        }
                    }
                }
                ScanEvent::Progress { phase, done, total } => {
                    live.report_count(*phase, *done, *total, term);
                }
                ScanEvent::HostUp { ip, mac, via, .. } => {
                    let fresh = !live.found.iter().any(|f| f.ip == *ip);
                    if let Some(f) = live.found.iter_mut().find(|f| f.ip == *ip) {
                        f.mac = f.mac.or(*mac);
                        f.via = *via;
                    } else {
                        live.found.push(Found {
                            ip: *ip,
                            mac: *mac,
                            via: *via,
                            open: vec![],
                        });
                    }
                    if fresh {
                        let mac = mac.map(|m| arp::format(&m));
                        let vendor = mac
                            .as_deref()
                            .and_then(crate::scan::oui::vendor)
                            .unwrap_or("")
                            .trim_end_matches([',', ' ']);
                        term.push(
                            Tone::Good,
                            format!(
                                "host   {:<15}  {:<17}  {:<5} {vendor}",
                                ip.to_string(),
                                mac.as_deref().unwrap_or("—"),
                                hosts::source_label(*via)
                            ),
                        );
                    }
                }
                ScanEvent::Port { target, state, .. } => {
                    if live.phase == Phase::Discovery {
                        live.phase = Phase::Ports;
                        live.done = 0;
                        live.total = live.found.len().max(1);
                        live.update_progress();
                    }
                    if let Some(cmd) = &mut term.active {
                        cmd.open += usize::from(*state == PortState::Open);
                        cmd.filtered += usize::from(*state == PortState::Filtered);
                    }
                    let open = *state == PortState::Open;
                    let line = format!("tcp    {:<21}  {}", target.to_string(), state.label_pl());
                    if *state == PortState::Filtered {
                        term.push_detail(Tone::Quiet, line);
                    } else {
                        term.push(if open { Tone::Open } else { Tone::Quiet }, line);
                    }
                    if open {
                        if let Some(f) = live.found.iter_mut().find(|f| f.ip == target.ip()) {
                            f.open.push((target.port(), String::new()));
                        } else {
                            live.found.push(Found {
                                ip: target.ip(),
                                mac: None,
                                via: Source::Tcp,
                                open: vec![(target.port(), String::new())],
                            });
                        }
                    }
                }
                ScanEvent::Service {
                    target,
                    proto,
                    name,
                    detail,
                    probe,
                    fields,
                    state,
                    ..
                } => {
                    let kind = match *probe {
                        "snmp" => "snmp",
                        "opcua" | "modbus" | "sunspec" | "s7" | "mms" | "iec104" | "dnp3"
                        | "enip" | "fox" | "bacnet" | "fins" | "knx" | "coap" => "ot",
                        _ => "usługa",
                    };
                    let description = if name.is_empty() {
                        state.label_pl()
                    } else {
                        name.as_str()
                    };
                    let mut line = format!(
                        "{kind:<6} {target:<21}  {proto:<3}  {description}  {}",
                        detail.chars().take(80).collect::<String>()
                    );
                    if kind == "snmp"
                        && let Some((_, value)) = fields
                            .iter()
                            .find(|(k, _)| *k == crate::model::ObservationKey::Name)
                    {
                        line.push_str(&format!(" sysName={value}"));
                    }
                    if let Some(cmd) = &mut term.parallel
                        && (kind == "snmp" || (kind == "ot" && *proto == "tcp"))
                    {
                        cmd.results += 1;
                        term.insert_parallel(Tone::Open, line);
                    } else if name.is_empty() && *state == PortState::Closed {
                        term.push_detail(Tone::Quiet, line);
                    } else {
                        term.push(
                            if name.is_empty() {
                                Tone::Quiet
                            } else {
                                Tone::Open
                            },
                            line,
                        );
                    }
                    if name.is_empty() {
                        continue;
                    }
                    let label = if *proto == "udp" {
                        format!("{}/udp {name}", target.port())
                    } else {
                        name.clone()
                    };
                    if let Some(f) = live.found.iter_mut().find(|f| f.ip == target.ip()) {
                        match f.open.iter_mut().find(|(p, _)| *p == target.port()) {
                            Some(slot) if *proto == "tcp" => slot.1 = label,
                            _ if *proto == "udp" => f.open.push((target.port(), label)),
                            _ => {}
                        }
                    }
                }
                ScanEvent::Foreign { ip, via } => {
                    term.push_detail(Tone::Info, format!("inna adresacja {ip} ({via})"));
                }
                ScanEvent::Observed { ip, key, value, .. } => {
                    let label = super::hosts::key_label(*key);
                    term.push(Tone::Info, format!("info   {ip:<15}  {label}: {value}"));
                }
                ScanEvent::DiscoveryDone {
                    direct,
                    retried,
                    tcp,
                    silent,
                    seconds,
                    ..
                } => {
                    term.push(
                        Tone::Info,
                        format!(
                            "└─ discover: {direct} ICMP/ARP, {retried} przy ponowieniu, {tcp} przez TCP, {silent} bez odpowiedzi, {seconds} s"
                        ),
                    );
                    live.tcp_ping = false;
                    live.discovered = true;
                    live.reset_counter(Phase::Ports, 0);
                    live.phase2 = Some(Instant::now());
                }
                ScanEvent::EgressCheck(check) => term.push(Tone::Info, format!("egress {check}")),
                ScanEvent::Egress { report, .. } => {
                    let line = format!("{} · {}", report.line(), report.checks.join(" · "));
                    if let Some(cmd) = &mut term.active {
                        cmd.scope = format!("{line}, ");
                    }
                    live.notes.push(line);
                }
                ScanEvent::Switch { ip, records, .. } => {
                    let line = format!(
                        "{ip}: odczyt SNMP przełącznika, {} wierszy tablic",
                        records.len()
                    );
                    term.push(Tone::Info, format!("snmp   {line}"));
                    live.notes.push(line);
                }
                ScanEvent::Warning { ip, warning } => {
                    let line = warning_text(warning, *ip);
                    term.push(Tone::Warn, format!("uwaga  {line}"));
                    live.notes.push(line);
                }
                // Service events already supply the results for this view.
                ScanEvent::OtChecked { .. } => {}
                ScanEvent::Finished { status, .. } => finished = Some(*status),
            }
        }
        if finished.is_none() {
            live.report_wait(term);
        }
        let elapsed = live.sample.0.elapsed();
        if elapsed.as_secs_f32() >= 1. {
            let total = live.handle.packets.load(Ordering::Relaxed);
            live.rate = (total - live.sample.1) as f32 / elapsed.as_secs_f32();
            live.sample = (Instant::now(), total);
        }
        if finished.is_none() && live.handle.events.is_empty() && live.handle.is_finished() {
            finished = Some(ScanStatus::Interrupted);
        }
        let Some(status) = finished else {
            return;
        };
        self.term.finish_command(status != ScanStatus::Complete);
        let live = self.live.take().expect("live scan");
        let seconds = live.started.elapsed().as_secs();
        let open = live.found.iter().map(|f| f.open.len()).sum();
        self.segment.foreign = live
            .recorder
            .foreign
            .iter()
            .map(|(ip, via)| (*ip, (*via).to_owned()))
            .collect();
        let (mut scan, _) = live.recorder.finish();
        scan.status = status;
        if scan.finished.is_none() {
            scan.finished = Some(now());
        }
        let hosts = self.finish_review(scan);
        self.term.push(
            if status == ScanStatus::Complete {
                Tone::Good
            } else {
                Tone::Warn
            },
            format!(
                "{} · {hosts} hostów · {open} otwartych portów · {seconds} s",
                status_text(status)
            ),
        );
        self.last = Some(Summary {
            status,
            hosts,
            open,
            seconds,
        });
    }

    pub(super) fn finish_review(&mut self, scan: Scan) -> usize {
        let known = self
            .project
            .db
            .as_ref()
            .and_then(|db| db.hosts().ok())
            .unwrap_or_default();
        let mut known = known;
        if self.project.db.is_none() {
            known.extend(
                self.project
                    .reviews
                    .iter()
                    .flat_map(|r| r.hosts.iter().cloned()),
            );
        }
        known.extend(self.host_edits.values().cloned());
        let segment = self.take_segment();
        let mut scan = scan;
        crate::segments::tag(&mut scan, segment);
        let r = correlate(scan, &self.project.scans, &known);
        let count = r.hosts.len();
        if let Some(db) = self.project.db.as_mut()
            && let Err(e) = db.save_scan(&r.scan, &r.hosts)
        {
            self.message = format!(
                "{:#}",
                e.context("Nie udało się zapisać. Wybierz „Plik → Zapisz kopię”.")
            );
            self.term.push(Tone::Warn, self.message.clone());
            self.pending = Some(r);
            return count;
        }
        if let Some(snapshot) = self.profiles.running.take()
            && let Some(db) = self.project.db.as_mut()
            && let Ok(json) = serde_json::to_string(&snapshot)
            && let Err(e) = db.set_meta(&format!("scan.{}.profile", r.scan.id), &json)
        {
            self.message = format!("{e:#}");
        }
        if let Some(db) = self.project.db.as_mut() {
            let skipped = std::mem::take(&mut self.segment.skipped);
            let foreign: Vec<serde_json::Value> = self
                .segment
                .foreign
                .iter()
                .map(|(ip, via)| serde_json::json!({"ip": ip, "via": via}))
                .collect();
            for (key, value) in [
                ("unreachable", serde_json::json!({"v":1,"ranges":skipped})),
                ("foreign", serde_json::json!({"v":1,"items":foreign})),
            ] {
                let empty = value["ranges"].as_array().is_some_and(Vec::is_empty)
                    || value["items"].as_array().is_some_and(Vec::is_empty);
                if !empty
                    && let Err(e) =
                        db.set_meta(&format!("scan.{}.{key}", r.scan.id), &value.to_string())
                {
                    self.message = format!("{e:#}");
                }
            }
        }
        self.attach_to_visit(r.scan.id, r.scan.started, segment);
        self.project.scans.push(r);
        self.project.rebuild();
        self.reconcile_actions();
        self.history.clear();
        if let Err(e) = self.project.save_structure() {
            self.message = format!("{e:#}");
        }
        self.current = self.project.reviews.len() - 1;
        self.previous = self.current.checked_sub(1);
        self.reversed = false;
        self.action(Self::store_pair);
        self.filters.clear();
        self.table_state.collapse();
        self.refresh();
        self.jump(1);
        self.workspace.review_tab = super::audit::ReviewTab::Summary;
        self.workspace.reports = false;
        let sum = self.build_summary();
        let name = crate::segments::name_of(&self.project.segments, segment);
        self.audit.notice = Some(crate::summary::notification(
            &name,
            sum.hosts,
            sum.findings(),
            sum.high(),
        ));
        // C4: etap testu separacji, gdy włączony i są znane hosty innych segmentów.
        if self.profiles.separation
            && !self.cards.is_empty()
            && self.separation_targets(segment).is_some()
        {
            self.action(Self::start_separation);
        }
        count
    }

    pub(super) fn scan_page(&mut self, ui: &mut Ui) {
        let before = self.settings_json();
        ui.spacing_mut().item_spacing.y = 7.;
        self.scan_connection(ui, ui.available_rect_before_wrap());
        if self.settings_json() != before {
            self.touch(|d| d.settings = true);
        }
    }
    pub(super) fn scan_panel(&mut self, ui: &mut Ui) {
        let before = self.settings_json();
        egui::ScrollArea::vertical()
            .id_salt("scan-options")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing = vec2(8., 4.);
                self.profile_section(ui);
                for section in [Self::additional_settings, Self::controller_options] {
                    ui.add_space(3.);
                    ui.separator();
                    section(self, ui);
                }
                Self::follow_scan_focus(ui);
            });
        if self.settings_json() != before {
            self.touch(|d| d.settings = true);
        }
    }

    fn scan_connection(&mut self, ui: &mut Ui, area: egui::Rect) {
        let p = self.p;
        let width = area.width();
        let form_height = (area.height() - 64.).max(40.);
        ScrollArea::vertical()
            .id_salt("scan-configuration")
            .max_height(form_height)
            .min_scrolled_height(0.)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_width(width);
                ui.spacing_mut().item_spacing = vec2(10., 5.);
                if self.live.as_ref().is_some_and(|l| l.discovered) {
                    self.discovered_hosts(ui);
                    ui.add_space(6.);
                }
                if self.wizard_visible() {
                    self.wizard_card(ui);
                } else {
                    self.connection_fields(ui);
                    ui.add_space(4.);
                    self.range_section(ui);
                    ui.add_space(4.);
                    self.segment_field(ui);
                }
                Self::follow_scan_focus(ui);
            });
        let footer = egui::Rect::from_min_max(area.left_bottom() - vec2(0., 46.), area.max);
        ui.scope_builder(egui::UiBuilder::new().max_rect(footer), |ui| {
            ui.horizontal(|ui| {
                let summary = self
                    .project
                    .reviews
                    .last()
                    .map(|r| format!("Ostatni przegląd  {}", local(r.scan.started)))
                    .unwrap_or_else(|| "Brak przeglądów w projekcie".into());
                if let Some(live) = &self.live {
                    let available = (ui.available_width() - 185.).max(60.);
                    ui.vertical(|ui| {
                        ui.set_width(available);
                        let text = format!("{:.1}%  ·  {}", 100. * live.overall(), live.activity());
                        ui.add(
                            egui::Label::new(Text::new(&text).size(theme::UI_TEXT).color(p.text))
                                .truncate(),
                        )
                        .on_hover_text(text);
                        ui.add(
                            egui::ProgressBar::new(live.overall())
                                .desired_width(available)
                                .desired_height(4.)
                                .fill(p.accent),
                        );
                    });
                } else if self.project.db.is_none() {
                    if ui.add(ghost(&p, "Utwórz projekt…")).clicked() {
                        self.action(|s| s.create(None));
                    }
                } else {
                    ui.label(Text::new(summary).size(theme::UI_TEXT).color(p.muted));
                    if self.live.is_none()
                        && self.last.is_some()
                        && self.open_visit().is_some()
                        && ui
                            .add(ghost(&p, "Następny segment"))
                            .on_hover_text(
                                "Odśwież karty i dopisz kolejny skan do bieżącego przeglądu",
                            )
                            .clicked()
                    {
                        self.action(Self::next_segment);
                    }
                    if self.live.is_none()
                        && self.resumable().is_some()
                        && ui
                            .add(ghost(&p, "Wznów"))
                            .on_hover_text(
                                "Dokończ przerwany skan w tym samym segmencie i przeglądzie",
                            )
                            .clicked()
                    {
                        self.action(Self::resume_scan);
                    }
                }
                ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                    if self.scan_button(ui).clicked() {
                        if self.live.is_some() {
                            self.stop_all();
                        } else {
                            self.action(Self::start_scan);
                        }
                    }
                    ui.label(
                        Text::new(if self.live.is_some() { "Esc" } else { "F5" })
                            .size(theme::UI_TEXT)
                            .color(p.muted),
                    );
                });
            });
        });
    }

    /// Hosty znalezione w fazie 1, widoczne przed końcem skanu (E3).
    fn discovered_hosts(&mut self, ui: &mut Ui) {
        let p = self.p;
        let Some(live) = &self.live else {
            return;
        };
        theme::card(&p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    Text::new(format!("Wykryte hosty: {}", live.found.len()))
                        .font(bold(theme::UI_TEXT)),
                );
                ui.label(
                    Text::new(live.phase2_line())
                        .size(theme::UI_TEXT)
                        .color(p.muted),
                );
            });
            ui.add_space(4.);
            egui::ScrollArea::vertical()
                .id_salt("discovered")
                .max_height(180.)
                .show(ui, |ui| {
                    egui::Grid::new("discovered-grid")
                        .num_columns(3)
                        .spacing([16., 4.])
                        .striped(true)
                        .show(ui, |ui| {
                            for f in &live.found {
                                ui.label(Text::new(f.ip.to_string()).monospace());
                                ui.label(
                                    Text::new(
                                        f.mac.map(crate::scan::oui::format_mac).unwrap_or_default(),
                                    )
                                    .monospace()
                                    .color(p.muted),
                                );
                                let ports: Vec<String> =
                                    f.open.iter().map(|(n, _)| n.to_string()).collect();
                                ui.label(if ports.is_empty() {
                                    "w trakcie".to_owned()
                                } else {
                                    ports.join(", ")
                                });
                                ui.end_row();
                            }
                        });
                });
        });
    }

    /// Dane dostępu SNMP. Community i hasła v3 nie są zapisywane w projekcie ani w profilu.
    fn snmp_fields(&mut self, ui: &mut Ui, inner: f32) {
        use crate::scan::probes::snmpv3::{AuthProto, PrivProto};
        let p = self.p;
        ui.horizontal(|ui| {
            ui.label(Text::new("Community").size(theme::UI_TEXT).color(p.muted));
            ui.add(
                egui::TextEdit::singleline(&mut self.community)
                    .min_size(vec2(0., theme::FIELD_H))
                    .margin(Margin::ZERO)
                    .align(egui::Align2::LEFT_CENTER)
                    .desired_width((inner - 110.).max(100.))
                    .hint_text("public, private (do 5, po przecinku)"),
            )
            .on_hover_text("Próbowane po kolei. Nie są zapisywane w projekcie ani w profilu.");
        });
        theme::switch_row(&p, ui, &mut self.profiles.snmp_v1, "Spróbuj też SNMP v1");
        theme::switch_row(
            &p,
            ui,
            &mut self.profiles.snmp_v3,
            "SNMP v3 (użytkownik i hasła)",
        );
        if !self.profiles.snmp_v3 {
            return;
        }
        let pr = &mut self.profiles;
        let width = (inner - 150.).max(100.);
        let field = |ui: &mut Ui, label: &str, text: &mut String, secret: bool| {
            ui.horizontal(|ui| {
                ui.label(Text::new(label).size(theme::UI_TEXT).color(p.muted));
                ui.add(
                    egui::TextEdit::singleline(text)
                        .min_size(vec2(0., theme::FIELD_H))
                        .margin(Margin::ZERO)
                        .align(egui::Align2::LEFT_CENTER)
                        .password(secret)
                        .desired_width(width),
                );
            });
        };
        field(ui, "Użytkownik", &mut pr.v3_user, false);
        ui.horizontal(|ui| {
            ui.label(
                Text::new("Uwierzytelnianie")
                    .size(theme::UI_TEXT)
                    .color(p.muted),
            );
            egui::ComboBox::from_id_salt("snmp-auth")
                .selected_text(pr.v3_auth.label())
                .show_ui(ui, |ui| {
                    for a in [AuthProto::None, AuthProto::Sha1, AuthProto::Sha256] {
                        ui.selectable_value(&mut pr.v3_auth, a, a.label());
                    }
                });
        });
        if pr.v3_auth != AuthProto::None {
            field(ui, "Hasło", &mut pr.v3_auth_pass, true);
            ui.horizontal(|ui| {
                ui.label(Text::new("Prywatność").size(theme::UI_TEXT).color(p.muted));
                egui::ComboBox::from_id_salt("snmp-priv")
                    .selected_text(pr.v3_priv.label())
                    .show_ui(ui, |ui| {
                        for a in [PrivProto::None, PrivProto::Aes128] {
                            ui.selectable_value(&mut pr.v3_priv, a, a.label());
                        }
                    });
            });
            if pr.v3_priv != PrivProto::None {
                field(ui, "Hasło prywatności", &mut pr.v3_priv_pass, true);
            }
        }
        ui.label(
            Text::new("Dane v3 zostają tylko w pamięci programu.")
                .size(theme::UI_TEXT)
                .color(p.muted),
        );
    }

    fn controller_options(&mut self, ui: &mut Ui) {
        self.reveal_search_result(ui, "Zapytania do sterowników OT");
        let p = self.p;
        ui.horizontal_wrapped(|ui| {
            self.section_title(ui, chrome::Icon::Settings, "Zapytania do sterowników OT");
            let count = self.ot_count();
            ui.label(
                Text::new(format!("{count}/{}", OT_PROBES.len()))
                    .size(theme::UI_TEXT)
                    .color(if count > 0 { p.warn } else { p.muted }),
            );
        });
        self.ot_probes(
            ui,
            ui.available_width(),
            !self.busy() && self.profile != Profile::PassiveOnly,
        );
    }
    fn follow_scan_focus(ui: &mut Ui) {
        if let Some(r) = ui
            .memory(|m| m.focused())
            .and_then(|id| ui.ctx().read_response(id))
            && ScrollArea::keyboard_focus(&r)
            && ui.min_rect().contains(r.rect.center())
        {
            r.scroll_to_me(None);
        }
    }

    fn section_title(&self, ui: &mut Ui, icon: chrome::Icon, name: &str) {
        let (r, _) = ui.allocate_exact_size(vec2(20., 32.), egui::Sense::hover());
        chrome::draw(ui, icon, r.center(), self.p.accent2);
        ui.label(Text::new(name).font(bold(16.)));
    }

    pub(super) fn adapter_table(&mut self, ui: &mut Ui) -> Option<usize> {
        let p = self.p;
        workspace::list_scroll_style(ui, p);
        let width = ui.available_width() - ui.spacing().scroll.allocated_width();
        const VISIBLE: usize = 6;
        const ROW: f32 = 36.;
        let start = if width < 600. { 32. } else { 36. };
        let minimum = [105., 58., 100., 84.];
        let spare = (width - start - minimum.iter().sum::<f32>()).max(0.);
        let mut offsets = [start; 5];
        let defaults = if width < 600. {
            [82., 136., 96.]
        } else {
            [(width * 0.17).clamp(100., 180.), 176., 122.]
        };
        let [kind, ip, status] = defaults;
        let base = [width - start - kind - ip - status, kind, ip, status];
        let excess: [f32; 4] = std::array::from_fn(|i| (base[i] - minimum[i]).max(0.));
        let total = excess.iter().sum::<f32>().max(1.);
        let fractions = self
            .adapter_widths
            .unwrap_or_else(|| excess.map(|v| v / total));
        for i in 0..4 {
            offsets[i + 1] = offsets[i] + minimum[i] + fractions[i] * spare;
        }
        offsets[4] = width;
        let paint =
            |ui: &mut Ui, rect: egui::Rect, fields: [&str; 4], header: bool, online: bool| {
                for (j, text) in fields.into_iter().enumerate() {
                    let cell = egui::Rect::from_min_max(
                        rect.left_top() + vec2(offsets[j], 0.),
                        egui::pos2(rect.left() + offsets[j + 1] - 10., rect.bottom()),
                    );
                    let color = if header || !online {
                        p.muted
                    } else if j == 3 {
                        p.good
                    } else {
                        p.text
                    };
                    let font = if header {
                        bold(theme::UI_TEXT)
                    } else if j == 2 {
                        FontId::monospace(theme::UI_TEXT)
                    } else {
                        FontId::proportional(theme::UI_TEXT)
                    };
                    let mut area = cell;
                    if j == 3 && !header {
                        ui.painter()
                            .circle_filled(cell.left_center() + vec2(4., 0.), 3., color);
                        area.min.x += 14.;
                    }
                    if header {
                        ui.painter()
                            .with_clip_rect(cell.intersect(ui.clip_rect()))
                            .text(
                                cell.left_center(),
                                egui::Align2::LEFT_CENTER,
                                text,
                                font,
                                color,
                            );
                    } else {
                        theme::data_cell(ui, area, text, font, color);
                    }
                }
            };
        let (head, _) = ui.allocate_exact_size(vec2(width, 28.), egui::Sense::hover());
        ui.painter().rect_filled(head, 6., p.raised);
        paint(
            ui,
            head,
            ["Interfejs", "Typ", "Adres lokalny", "Stan"],
            true,
            false,
        );
        let mut pick = None;
        let visible = self.visible_cards();
        let position = visible.iter().position(|&i| i == self.card);
        let key = ui.scope_id().with("last-adapter");
        let reveal = ui.data_mut(|d| {
            let previous = d.get_temp::<usize>(key);
            d.insert_temp(key, position.unwrap_or(usize::MAX));
            previous != position
        });
        let mut list = egui::ScrollArea::vertical()
            .id_salt("network-adapters")
            .animated(false)
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible);
        if reveal && let Some(position) = position {
            let previous = egui::scroll_area::State::load(
                ui.ctx(),
                ui.make_persistent_id(egui::IdSalt::new("network-adapters")),
            )
            .map_or(0., |s| s.clamped_offset().y);
            list = list.vertical_scroll_offset(ScrollArea::reveal(
                previous,
                position,
                ROW,
                VISIBLE as f32 * ROW,
                visible.len(),
            ));
        }
        list.max_height(VISIBLE as f32 * ROW)
            .min_scrolled_height(VISIBLE as f32 * ROW)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 0.;
                for (slot, &i) in visible.iter().enumerate() {
                    let c = &self.cards[i];
                    let selected = i == self.card;
                    let (_, r) = ui.allocate_space(vec2(width, ROW));
                    let response = ui.interact(
                        egui::Rect::from_center_size(
                            r.left_center() + vec2(17., 0.),
                            vec2(28., 28.),
                        ),
                        ui.make_persistent_id(("adapter", &c.guid, &c.name)),
                        egui::Sense::click(),
                    );
                    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
                    if selected || response.hovered() || response.has_focus() {
                        ui.painter().rect_filled(
                            r,
                            5.,
                            if selected { p.surface } else { p.raised },
                        );
                    }
                    if response.has_focus() {
                        ui.painter().rect_stroke(
                            r,
                            5.,
                            Stroke::new(1., p.accent2),
                            egui::StrokeKind::Inside,
                        );
                    }
                    let center = r.left_center() + vec2(17., 0.);
                    ui.painter().circle_stroke(
                        center,
                        6.,
                        Stroke::new(1.4, if selected { p.accent2 } else { p.muted }),
                    );
                    if selected {
                        ui.painter().circle_filled(center, 3., p.accent2);
                    }
                    let ip = source_prefix(c)
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "Brak IPv4".into());
                    let status = if c.active() {
                        "Połączona"
                    } else {
                        "Rozłączona"
                    };
                    let kind = c.kind.as_str();
                    let name = if c.description.is_empty() || c.description == c.name {
                        c.name.clone()
                    } else {
                        format!("{}   ·   {}", c.name, c.description)
                    };
                    paint(
                        ui,
                        r,
                        [&name, if kind.is_empty() { "—" } else { kind }, &ip, status],
                        false,
                        c.active(),
                    );
                    if ScrollArea::keyboard_focus(&response) {
                        response.scroll_to_me(None);
                    }
                    if response.clicked() {
                        pick = Some(i);
                        ui.data_mut(|d| d.insert_temp(key, slot));
                    }
                    response.on_hover_text(format!("Wybierz kartę {}", c.name));
                }
                for i in visible.len()..VISIBLE {
                    let (r, _) = ui.allocate_exact_size(vec2(width, ROW), egui::Sense::hover());
                    if visible.is_empty() && i == 0 {
                        ui.painter().text(
                            r.left_center() + vec2(12., 0.),
                            egui::Align2::LEFT_CENTER,
                            if self.cards.is_empty() {
                                "Brak kart sieciowych."
                            } else {
                                "Brak połączonych kart. Włącz „Pokaż rozłączone”."
                            },
                            FontId::proportional(theme::UI_TEXT),
                            p.muted,
                        );
                    } else {
                        for x in &offsets[..4] {
                            ui.painter().text(
                                r.left_center() + vec2(*x, 0.),
                                egui::Align2::LEFT_CENTER,
                                "—",
                                FontId::proportional(theme::UI_TEXT),
                                p.muted.gamma_multiply(0.55),
                            );
                        }
                    }
                }
            });
        // Register grips after rows so Tab goes to the interface choices first.
        for i in 0..3 {
            let center = head.left_center() + vec2(offsets[i + 1] - 5., 0.);
            let grip=ui.interact(egui::Rect::from_center_size(center,vec2(10.,head.height())),
                ui.scope_id().with(("adapter-divider",i)),egui::Sense::click_and_drag())
                .on_hover_cursor(egui::CursorIcon::ResizeHorizontal)
                .on_hover_text("Przeciągnij lub użyj Shift + ← / →. Dwuklik lub Enter przywraca domyślne szerokości.");
            let active = grip.hovered() || grip.has_focus() || grip.dragged();
            ui.painter().vline(
                center.x,
                head.shrink(5.).y_range(),
                Stroke::new(
                    1.3,
                    if active {
                        p.accent
                    } else {
                        p.muted.gamma_multiply(0.5)
                    },
                ),
            );
            let dx = if grip.dragged() {
                grip.drag_delta().x
            } else {
                keyboard_motion(&grip).x
            };
            if grip.double_clicked() || grip.has_focus() && ui.input(|k| k.key_pressed(Key::Enter))
            {
                self.adapter_widths = None;
                ui.ctx().request_repaint();
            } else if spare > 0. && dx != 0. {
                let mut next = fractions;
                let shift = (dx / spare).clamp(-next[i], next[i + 1]);
                next[i] += shift;
                next[i + 1] -= shift;
                self.adapter_widths = Some(next);
                ui.ctx().request_repaint();
            }
        }
        pick
    }

    pub(super) fn connection_fields(&mut self, ui: &mut Ui) {
        self.reveal_search_result(ui, "Połączenie");
        let p = self.p;
        let inner = ui.available_width();
        let locked = self.busy();
        ui.horizontal(|ui| {
            self.section_title(ui, chrome::Icon::Network, "Połączenie");
            ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                if chrome::refresh_button(
                    ui,
                    p,
                    &mut self.adapters.feedback,
                    [
                        "Odśwież karty",
                        "Odświeżono karty",
                        "Nie udało się odświeżyć kart",
                    ],
                    !locked && !self.adapters.manual,
                ) {
                    self.request_cards(ui.ctx(), true);
                }
                theme::toggle(&p, ui, &mut self.adapters.show_down);
                if ui
                    .add(
                        egui::Label::new(
                            Text::new("Pokaż rozłączone")
                                .size(theme::UI_TEXT)
                                .color(p.muted),
                        )
                        .sense(egui::Sense::click()),
                    )
                    .clicked()
                {
                    self.adapters.show_down = !self.adapters.show_down;
                }
            });
        });
        ui.add_space(4.);
        ui.add_enabled_ui(!locked, |ui| {
            let pick = self.adapter_table(ui);
            if let Some(i) = pick
                && i != self.card
            {
                self.card = i;
                self.reset_range();
                if let Some(c) = self.cards.get(i) {
                    self.term.prompt = format!("nexora-scan@{}", c.name.replace(' ', "-"));
                }
            }
            if let Some(c) = self.cards.get(self.card) {
                let gw = if c.gateways.is_empty() {
                    "brak".into()
                } else {
                    c.gateways.join(", ")
                };
                let dns = if c.dns.is_empty() {
                    "brak".into()
                } else {
                    c.dns.join(", ")
                };
                ui.add_space(2.);
                Frame::new()
                    .fill(p.surface)
                    .corner_radius(8)
                    .inner_margin(Margin::symmetric(12, 9))
                    .show(ui, |ui| {
                        ui.set_width(inner - 24.);
                        ui.columns(3, |cols| {
                            for (col, (title, value)) in cols.iter_mut().zip([
                                ("MAC", c.mac.as_str()),
                                ("Brama", &gw),
                                ("DNS", &dns),
                            ]) {
                                col.spacing_mut().item_spacing.y = 2.;
                                col.spacing_mut().interact_size.y = 16.;
                                col.label(Text::new(title).size(theme::UI_TEXT).color(p.muted));
                                col.add(
                                    egui::Label::new(
                                        Text::new(if value.is_empty() { "—" } else { value })
                                            .font(FontId::monospace(theme::UI_TEXT)),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(value);
                            }
                        });
                    });
                if !c.active() {
                    ui.label(
                        Text::new("Karta jest rozłączona. Podłącz kabel albo wybierz inną kartę.")
                            .size(theme::UI_TEXT)
                            .color(p.warn),
                    );
                } else if c.gateways.is_empty() {
                    ui.label(
                        Text::new(
                            "Brak bramy: sieć izolowana albo brak DHCP. Sprawdź zakres ręcznie.",
                        )
                        .size(theme::UI_TEXT)
                        .color(p.warn),
                    );
                }
            }
        });
    }

    pub(super) fn range_section(&mut self, ui: &mut Ui) {
        self.reveal_search_result(ui, "Zakres adresów");
        let p = self.p;
        let inner = ui.available_width();
        ui.horizontal(|ui| {
            self.section_title(ui, chrome::Icon::Network, "Zakres adresów");
            ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                ui.add_enabled_ui(!self.busy(), |ui| {
                    let mut span = self.span;
                    if theme::segmented(
                        &p,
                        ui,
                        &mut span,
                        &[(false, "CIDR / lista"), (true, "Od – do")],
                        220_f32.min(inner - 155.),
                    ) {
                        self.span = span;
                        if span
                            && (self.range_from.trim().is_empty()
                                || self.range_to.trim().is_empty())
                        {
                            self.fill_span();
                        }
                    }
                });
            });
        });
        ui.add_enabled_ui(!self.busy(),|ui|{
                ui.horizontal(|ui| {
                    let button = 96.;
                    let field = range_field;
                    let free = inner - button - ui.spacing().item_spacing.x;
                    if self.span {
                        let label = |ui: &mut Ui, t: &str| {
                            ui.label(Text::new(t).size(theme::UI_TEXT).color(p.muted));
                        };
                        // Dwa pola po 50% miejsca minus etykiety „od” i „do”.
                        let half = ((free - 2. * 20. - 3. * ui.spacing().item_spacing.x) / 2.).max(80.);
                        label(ui, "od");
                        ui.add(field(&mut self.range_from, half, "10.1.2.1"));
                        label(ui, "do");
                        ui.add(field(&mut self.range_to, half, "10.3.10.254"));
                    } else {
                        ui.add(field(
                            &mut self.range,
                            free,
                            "np. 10.20.0.0/24, 10.20.1.10-10.20.1.50",
                        ));
                    }
                    if ui
                        .add(ghost(&p, "Z karty").min_size(vec2(button, theme::BUTTON_H)))
                        .on_hover_text("Podsieć wybranej karty")
                        .clicked()
                    {
                        self.reset_range();
                    }
                });
                ui.add_space(4.);
                self.route_lines(ui);
                match self.scope() {
                    Ok(s) => {
                        let mut text = format!(
                            "{} adresów, {} pominiętych (sieć, rozgłoszenie, ten komputer)",
                            s.requested, s.skipped
                        );
                        if let Some(w) = s.warning {
                            text.push_str(&format!("  ·  {w}"));
                        }
                        ui.label(Text::new(text).size(theme::UI_TEXT).color(p.muted));
                        if s.requested > 1024 {
                            ui.label(
                                Text::new(format!(
                                    "⚠ Duży zakres: {} adresów, szacowany czas ok. {} min. Upewnij się, że zakres jest właściwy.",
                                    s.requested,
                                    self.estimate_minutes(s.requested)
                                ))
                                .size(theme::UI_TEXT)
                                .color(p.warn),
                            );
                        }
                    }
                    Err(e) => {
                        ui.label(Text::new(format!("{e:#}")).size(theme::UI_TEXT).color(p.warn));
                    }
                }
            });
    }

    fn profile_section(&mut self, ui: &mut Ui) {
        self.reveal_search_result(ui, "Profil skanu");
        let p = self.p;
        let inner = ui.available_width();
        ui.horizontal(|ui| self.section_title(ui, chrome::Icon::Scan, "Profil skanu"));
        ui.add_enabled_ui(!self.busy(),|ui|{
                if self.profile != Profile::PassiveOnly {
                    self.profile_picker(ui, inner);
                } else {
                    let mut preset: Option<Preset> = None;
                    if theme::segmented(&p,ui,&mut preset,&[
                        (Some(Preset::Ot),"OT"),(Some(Preset::It),"IT"),(Some(Preset::Custom),"Własny")
                    ],inner) && let Some(value)=preset{self.set_preset(value);}
                }
                if self.profile == Profile::PassiveOnly {
                    ui.colored_label(p.warn,"Poprzedni tryb nie jest już obsługiwany. Skanowanie pozostaje wyłączone do czasu wyboru profilu.");
                    return;
                }
                self.profile_fields(ui, inner);
        });
    }

    fn additional_settings(&mut self, ui: &mut Ui) {
        self.reveal_search_result(ui, "Opcje dodatkowe");
        let p = self.p;
        let inner = ui.available_width();
        let active = self.profile != Profile::PassiveOnly;
        ui.horizontal(|ui| self.section_title(ui, chrome::Icon::Settings, "Opcje dodatkowe"));
        ui.add_enabled_ui(!self.busy(), |ui|{
                ui.add_enabled_ui(active, |ui| {
                    ui.spacing_mut().item_spacing.y = 4.;
                    theme::switch_row(
                        &p,
                        ui,
                        &mut self.assume_up,
                        "Porty także na adresach bez odpowiedzi ARP/ICMP",
                    );
                    theme::switch_row(&p, ui, &mut self.snmp, "Odczyt SNMP (tylko GET)");
                    if self.snmp {
                        self.snmp_fields(ui, inner);
                    }
                    theme::switch_row(
                        &p,
                        ui,
                        &mut self.profiles.separation,
                        "Test separacji po skanie",
                    )
                    .on_hover_text("Po skanie sprawdza, czy z tego miejsca odpowiadają znane hosty innych segmentów: jedno ICMP i znane otwarte porty TCP, bez zapytań OT.");
                    theme::switch_row(
                        &p,
                        ui,
                        &mut self.egress,
                        "Test wyjścia do Internetu",
                    );
                    if self.egress {
                        Frame::new()
                            .fill(p.warn.gamma_multiply(0.12))
                            .corner_radius(10)
                            .inner_margin(Margin::same(10))
                            .show(ui, |ui| {
                                ui.set_width(inner - 20.);
                                ui.label(
                                    Text::new(format!(
                                        "Ustawienie jest zapamiętywane. Test wysyła zapytania DNS o {} do serwera karty oraz do {} i {}. Sprawdza TCP 443 dla obu adresów i nazw one.one.one.one oraz dns.quad9.net. Wysyła do {} pakietów ICMP z rosnącym TTL. Systemy IDS mogą to zgłosić. Uruchamiaj w uzgodnieniu z właścicielem sieci.",
                                        crate::scan::egress::DNS_NAME,
                                        crate::scan::egress::TCP_TARGETS[0],
                                        crate::scan::egress::TCP_TARGETS[1],
                                        crate::scan::egress::HOPS
                                    ))
                                    .size(theme::UI_TEXT)
                                    .color(p.warn),
                                );
                            });
                    }
                });
            });
    }

    fn profile_fields(&mut self, ui: &mut Ui, width: f32) {
        let p = self.p;
        let custom = self.preset == Preset::Custom;
        if custom {
            ui.horizontal_wrapped(|ui| {
                for (label, profile) in [
                    ("Limity i porty OT", Profile::OtSafe),
                    ("Limity i porty IT", Profile::ItStandard),
                ] {
                    if ui
                        .add(ghost(&p, label).min_size(vec2(110., theme::BUTTON_H)))
                        .on_hover_text("Zastąp limity i porty TCP wartościami z profilu")
                        .clicked()
                    {
                        self.custom = profile.limits().bounded();
                        self.ports = port_list(profile);
                    }
                }
            });
            ui.columns(3, |cols| {
                for (col, label) in cols
                    .iter_mut()
                    .zip(["Pakiety/s", "Hosty naraz", "Poł./host"])
                {
                    col.add(egui::Label::new(Text::new(label).size(theme::UI_TEXT)).truncate())
                        .on_hover_text(label);
                }
                let l = &mut self.custom;
                for (col, drag) in cols.iter_mut().zip([
                    egui::DragValue::new(&mut l.per_second).range(1..=100),
                    egui::DragValue::new(&mut l.hosts).range(1..=32),
                    egui::DragValue::new(&mut l.per_host).range(1..=4),
                ]) {
                    col.add_sized([col.available_width(), theme::FIELD_H], drag);
                }
            });
            if self.custom.per_second > 20 {
                ui.colored_label(
                    p.warn,
                    "Powyżej tempa OT. Używaj tylko w sieciach bez sterowników.",
                );
            }
        }
        ui.label(
            Text::new("Porty TCP")
                .font(bold(theme::UI_TEXT))
                .color(p.muted),
        );
        let mut preset = port_list(self.profile);
        let text = if custom { &mut self.ports } else { &mut preset };
        let font = FontId::monospace(theme::UI_TEXT);
        let line = ui
            .painter()
            .layout_no_wrap("0".into(), font.clone(), p.text)
            .size()
            .y;
        ScrollArea::vertical()
            .id_salt("tcp-list")
            .max_height(line * 5. + 8.)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                let response = ui.add_enabled(
                    custom,
                    egui::TextEdit::multiline(text)
                        .font(font)
                        .margin(Margin::symmetric(4, 4))
                        .desired_rows(1)
                        .desired_width(width.min(ui.available_width()) - 10.)
                        .hint_text("22, 80, 443, 502"),
                );
                if response.changed() {
                    *text = text.replace(['\n', '\r'], " ");
                    text.retain(custom_char);
                }
            });
        let ports = match parse_ports(text) {
            Ok(ports) => ports.len(),
            Err(e) => {
                ui.colored_label(p.bad, e.to_string());
                0
            }
        };
        if custom {
            self.set_preset(Preset::Custom);
            if ports == 0 {
                ui.colored_label(p.bad, "Wybierz od 1 do 4096 portów TCP.");
            }
        }
        let l = self.profile.limits();
        let minutes = self
            .scope()
            .map(|s| self.estimate_minutes(s.requested))
            .unwrap_or_default();
        let label = format!(
            "{ports} portów · {} pakietów/s · {} hostów naraz · {} poł./host · szac. czas: ~{minutes} min",
            l.per_second, l.hosts, l.per_host
        );
        ui.add(egui::Label::new(Text::new(&label).size(theme::UI_TEXT).color(p.muted)).wrap())
            .on_hover_text(label);
    }

    fn ot_probes(&mut self, ui: &mut Ui, inner: f32, active: bool) {
        let p = self.p;
        ui.add_enabled_ui(active, |ui| {
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::Label::new(
                                Text::new("Tylko odczyt. Włączaj w uzgodnieniu z właścicielem instalacji.")
                                    .size(theme::UI_TEXT)
                                    .color(p.warn),
                            )
                            .wrap(),
                        )
                        .on_hover_text("Każde zapytanie jest tylko do odczytu, ale starsze sterowniki mogą źle reagować na nietypowy ruch.");
                    });
                    ui.add_space(4.);
                    ui.label(Text::new("Pola ograniczają zapytania do portów skanu. Dla UDP dostępne są tylko porty domyślne.").size(theme::UI_TEXT).color(p.muted));
                    let columns = if inner >= 420. {2} else {1};
                    let mut ot = self.ot.clone();
                    let mut fields=OT_PROBES.iter().zip(ot_flags(&mut ot)).enumerate();
                    for _ in 0..OT_PROBES.len().div_ceil(columns) {
                        ui.columns(columns, |cols| {
                            for (col,(n,((name,what),flag))) in cols.iter_mut().zip(fields.by_ref()){
                                theme::switch_row(&p,col,flag,name).on_hover_text(*what);
                                let key=OT_KEYS[n];
                                let text=self.ot_ports.entry(key.into()).or_default();
                                ot_field(col,&p,key,text,*flag);
                            }
                        });
                    }
                    drop(fields);
                    self.ot = ot;
                    if self.ot_count() > 0 {
                        ui.add_space(4.);
                        if ui
                            .add(
                                Button::new(Text::new("Wyłącz wszystkie").size(theme::UI_TEXT).color(p.muted))
                                    .frame(false),
                            )
                            .clicked()
                        {
                            self.ot = OtOptions::default();
                        }
                    }
                });
    }

    fn ot_count(&self) -> usize {
        let mut o = self.ot.clone();
        ot_flags(&mut o).iter().filter(|b| ***b).count()
    }

    pub(super) fn estimate_minutes(&self, addresses: u64) -> u64 {
        let limits = self.profile.limits();
        if limits.per_second == 0 {
            return 0;
        }
        let arp = addresses * 3;
        let hosts = addresses / 6;
        let ports = if self.preset == Preset::Custom {
            parse_ports(&self.ports).unwrap_or_default().len()
        } else {
            tcp::default_ports(self.profile).len()
        } as u64;
        (arp + hosts * ports * 4) / u64::from(limits.per_second) / 60 + 1
    }
}

pub(super) fn profile_label(p: Profile) -> &'static str {
    match p {
        Profile::Custom(_) => "Własny",
        Profile::OtSafe => "OT bezpieczny",
        Profile::ItStandard => "IT standard",
        Profile::PassiveOnly => "Brak profilu",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{Fixture, replay};
    #[test]
    fn visible_interfaces_follow_connection_and_preserve_selection() {
        let card = |name: &str, status| Adapter {
            guid: name.into(),
            name: name.into(),
            status,
            ..Default::default()
        };
        let mut a = App::default();
        a.update_cards(vec![card("A", 2), card("B", 2)], false);
        assert!(a.visible_cards().is_empty());
        a.adapters.show_down = true;
        assert_eq!(a.visible_cards(), vec![0, 1]);
        a.adapters.show_down = false;
        a.update_cards(vec![card("A", 2), card("B", 1)], false);
        assert_eq!(a.visible_cards(), vec![1]);
        assert_eq!(a.card, 1);
        a.range = "ręczny".into();
        a.update_cards(vec![card("A", 1), card("B", 2), card("C", 2)], false);
        assert_eq!(a.visible_cards(), vec![0, 1]);
        assert_eq!(a.cards[a.card].guid, "B");
        assert!(!a.cards[a.card].active());
        a.update_cards(vec![card("A", 1)], false);
        assert_eq!(a.cards[a.card].status, 6);
        assert_eq!(a.cards[a.card].guid, "B");
        let mut b = App::default();
        b.restore_prefs(&a.prefs_json());
        b.update_cards(vec![card("A", 1)], false);
        assert_eq!(b.cards[b.card].guid, "B");
        b.update_cards(vec![card("B", 1), card("A", 2)], false);
        assert_eq!(b.visible_cards(), vec![b.card]);
        assert_eq!(b.cards[b.card].guid, "B");
        assert!(b.cards[b.card].active());
        assert_eq!(b.range, "ręczny");
    }

    #[test]
    fn ot_lists_and_settings_are_restrictive() -> Result<()> {
        assert!(parse_ot_ports("")?.is_empty());
        assert_eq!(parse_ot_ports("502, 10502 ,")?, vec![502, 10502]);
        for bad in ["0", "65536", "502-503", "a", ",,"] {
            assert!(parse_ot_ports(bad).is_err());
        }
        assert_eq!(
            "x5;02".chars().filter(|c| ot_char(*c)).collect::<String>(),
            "502"
        );
        let mut a = App::default();
        a.ot.modbus = true;
        a.ot_ports.insert("modbus".into(), "502, 10502".into());
        let mut b = App::default();
        b.restore_prefs(&a.prefs_json());
        assert_eq!(b.ot_ports, a.ot_ports);
        assert_eq!(b.ot, OtOptions::default());
        b.ot.s7 = true;
        b.restore_settings(&a.settings_json());
        assert_eq!(b.ot_ports, a.ot_ports);
        assert_eq!(b.ot, OtOptions::default());
        b.ot.fins = true;
        b.restore_settings("{");
        assert_eq!(b.ot, OtOptions::default());
        b.ot.knx = true;
        b.replace(Project::default());
        assert_eq!(b.ot, OtOptions::default());
        Ok(())
    }

    #[test]
    fn fixture_commands_have_results_and_summaries() -> Result<()> {
        let mut app = App::default();
        assert!(app.can_scan().unwrap_err().contains("projekt"));
        let (send, events) = crossbeam_channel::unbounded();
        let at = now();
        let mut ports = Vec::new();
        let mut hosts = Vec::new();
        for row in replay(Fixture::First, &AtomicBool::new(false))? {
            if let crate::scan::ScanEvent::Host(_, observations, services) = row {
                let ip = observations
                    .iter()
                    .find(|o| o.key == crate::model::ObservationKey::Ip)
                    .unwrap()
                    .value
                    .parse()?;
                hosts.push(ScanEvent::HostUp {
                    ip,
                    mac: None,
                    via: Source::Table,
                    ttl: None,
                    gateway: None,
                    rtt_ms: None,
                    attempts: None,
                    late: false,
                    at,
                });
                for s in services {
                    ports.push(ScanEvent::Port {
                        target: std::net::SocketAddr::new(ip, s.port),
                        state: s.state,
                        at,
                    });
                }
            }
        }
        let targets = hosts.len();
        let numbers = ports
            .iter()
            .filter_map(|p| match p {
                ScanEvent::Port { target, .. } => Some(target.port()),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        send.send(ScanEvent::Started {
            targets,
            skipped: 0,
            ports: numbers.into_iter().collect(),
            ot_ports: 0,
            at,
        })?;
        for h in hosts {
            send.send(h)?;
        }
        send.send(ScanEvent::Stage(Stage::Multicast))?;
        send.send(ScanEvent::Stage(Stage::Tcp(targets)))?;
        for p in ports {
            send.send(p)?;
        }
        send.send(ScanEvent::Stage(Stage::Udp {
            hosts: targets,
            probes: vec!["snmp", "netbios"],
        }))?;
        send.send(ScanEvent::Service {
            target: "192.0.2.1:161".parse()?,
            probe: "snmp",
            proto: "udp",
            state: PortState::Open,
            source: Source::Snmp,
            name: "SNMP".into(),
            detail: "PLC-1".into(),
            fields: vec![],
            at,
        })?;
        send.send(ScanEvent::Stage(Stage::Switches(1)))?;
        send.send(ScanEvent::Stage(Stage::Egress))?;
        send.send(ScanEvent::Finished {
            status: ScanStatus::Complete,
            at,
        })?;
        app.egress = true;
        app.term.command("nexora-scan --iface TEST");
        app.live = Some(Live {
            handle: ScanHandle::recorded(events),
            recorder: Recorder::new(Scan::new(at, ScanStatus::Interrupted)),
            started: Instant::now(),
            targets: 0,
            phase: Phase::Discovery,
            done: 0,
            total: 0,
            found: vec![],
            notes: vec![],
            rate: 0.,
            progress: 0.,
            tcp_planned: true,
            tcp_ping: false,
            late_pass: false,
            last_advance: Instant::now(),
            waiting_reported: false,
            ot_tcp: vec!["modbus"],
            ports: vec![],
            sample: (Instant::now(), 0),
            discovered: false,
            phase2: None,
        });
        app.poll_scan(&egui::Context::default());
        assert!(app.egress);
        let log = app.term.text();
        assert!(log.contains("udp-probe snmp,netbios"));
        assert!(log.contains("PLC-1"));
        let commands = log.split(":~$").skip(1).collect::<Vec<_>>();
        assert_eq!(commands.len(), 9, "{log}");
        for cmd in commands {
            assert_eq!(cmd.matches("└─").count(), 1, "{cmd}");
            assert!(
                cmd.split("└─")
                    .next()
                    .unwrap()
                    .lines()
                    .skip(1)
                    .any(|l| !l.contains("    --") && l.len() > 10),
                "{cmd}"
            );
        }
        Ok(())
    }

    #[test]
    fn tcp_progress_is_visible_without_replies_and_out_of_order_events_do_not_rewind_it()
    -> Result<()> {
        let mut app = App::default();
        let (send, events) = crossbeam_channel::unbounded();
        let at = 1000;
        app.live = Some(Live {
            handle: ScanHandle::recorded_running(events),
            recorder: Recorder::new(Scan::new(at, ScanStatus::Interrupted)),
            started: Instant::now(),
            targets: 1,
            phase: Phase::Discovery,
            done: 0,
            total: 0,
            found: vec![],
            notes: vec![],
            rate: 0.,
            progress: 0.,
            tcp_planned: true,
            tcp_ping: false,
            late_pass: false,
            last_advance: Instant::now(),
            waiting_reported: false,
            ot_tcp: vec![],
            ports: vec![],
            sample: (Instant::now(), 0),
            discovered: false,
            phase2: None,
        });

        let ctx = egui::Context::default();
        let count = |done, total| -> Result<()> {
            send.send(ScanEvent::Progress {
                phase: Phase::Discovery,
                done,
                total,
            })?;
            Ok(())
        };
        count(254, 254)?;
        send.send(ScanEvent::Stage(Stage::TcpPing(233)))?;
        app.poll_scan(&ctx);
        let live = app.live.as_mut().unwrap();
        assert_eq!(live.overall(), 0.20);
        assert!(live.activity().contains("0/233"));
        live.last_advance = Instant::now() - std::time::Duration::from_secs(16);
        app.poll_scan(&ctx);
        app.poll_scan(&ctx);
        assert_eq!(app.term.text().matches("bez nowego wyniku").count(), 1);
        count(120, 233)?;
        count(119, 233)?;
        app.poll_scan(&ctx);
        let live = app.live.as_ref().unwrap();
        assert!(live.activity().contains("120/233"));
        assert!((0.30..0.31).contains(&live.overall()));
        assert!(live.found.is_empty());
        count(233, 233)?;
        app.poll_scan(&ctx);
        assert!(app.term.text().contains("233/233"));
        assert_eq!(app.term.active.as_ref().unwrap().results, 0);
        let live = app.live.as_mut().unwrap();
        assert_eq!(live.overall(), 0.4);
        live.handle.stop();
        Ok(())
    }

    #[test]
    fn hosts_are_visible_after_discovery_before_the_scan_ends() -> Result<()> {
        let mut app = App::default();
        let (send, events) = crossbeam_channel::unbounded();
        let at = 1_000;
        send.send(ScanEvent::HostUp {
            ip: "192.0.2.10".parse()?,
            mac: Some([0, 0x1b, 0x1b, 0, 0, 1]),
            via: Source::Arp,
            ttl: None,
            gateway: None,
            rtt_ms: None,
            attempts: None,
            late: false,
            at,
        })?;
        send.send(ScanEvent::DiscoveryDone {
            hosts: 1,
            direct: 1,
            retried: 0,
            tcp: 0,
            silent: 0,
            seconds: 1,
            at,
        })?;
        app.live = Some(Live {
            handle: ScanHandle::recorded_running(events),
            recorder: Recorder::new(Scan::new(at, ScanStatus::Interrupted)),
            started: Instant::now(),
            targets: 1,
            phase: Phase::Discovery,
            done: 0,
            total: 0,
            found: vec![],
            notes: vec![],
            rate: 0.,
            progress: 0.,
            tcp_planned: true,
            tcp_ping: false,
            late_pass: false,
            last_advance: Instant::now(),
            waiting_reported: false,
            ot_tcp: vec![],
            ports: vec![],
            sample: (Instant::now(), 0),
            discovered: false,
            phase2: None,
        });
        app.poll_scan(&egui::Context::default());
        let live = app.live.as_mut().context("skan nadal trwa")?;
        assert!(live.discovered && live.phase2.is_some());
        assert_eq!(live.found.len(), 1);
        assert!(live.phase2_line().starts_with("Faza 2: porty i usługi"));
        live.phase = Phase::Ports;
        live.total = 10;
        live.done = 5;
        live.phase2 = Instant::now().checked_sub(std::time::Duration::from_secs(300));
        assert_eq!(live.remaining_minutes(), Some(5));
        live.handle.stop();
        Ok(())
    }

    #[test]
    fn stopped_and_failed_commands_warn() {
        let mut t = Terminal::default();
        t.command("nexora-scan");
        t.push(Tone::Warn, "Błąd operacji");
        t.finish_command(false);
        assert!(t.lines.back().unwrap().tone == Tone::Warn);
        t.command("arp-scan");
        t.finish_command(true);
        assert!(t.lines.back().unwrap().tone == Tone::Warn);
    }
}
