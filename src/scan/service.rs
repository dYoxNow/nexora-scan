use super::api::{NetApi, TcpOutcome, TcpSession, UdpReply};
use super::catalog::{CATALOG, Entry, Level};
use super::events::CheckResult;
use super::plan::OtOptions;
use super::probes::{self, Exchange, Found, LIMIT, Target, udp::UdpProbe, web};
use super::rate::Slot;
use super::tcp;
use crate::model::ObservationKey;
use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

pub const BANNER_WAIT: Duration = Duration::from_secs(2);
pub const PORT_BUDGET: Duration = Duration::from_secs(6);
pub const ATTEMPTS: usize = 4;
pub const UDP_WAIT: Duration = Duration::from_millis(1500);

pub const OT_PORTS: &[(u16, u16)] = &[
    (102, 102),
    (502, 503),
    (789, 789),
    (1217, 1217),
    (1502, 1502),
    (1911, 1911),
    (1962, 1962),
    (2222, 2222),
    (2404, 2404),
    (2455, 2455),
    (4059, 4059),
    (4840, 4843),
    (4911, 4911),
    (5006, 5007),
    (5094, 5094),
    (9600, 9600),
    (18245, 18245),
    (20000, 20000),
    (20547, 20547),
    (34962, 34964),
    (44818, 44818),
    (47808, 47808),
    (48010, 48010),
];

pub const OT_ORDER: &[&str] = &[
    "opcua", "modbus", "enip", "iec104", "dnp3", "s7", "fox", "sunspec", "mms",
];

pub fn ot_port(port: u16) -> bool {
    OT_PORTS.iter().any(|(a, b)| (*a..=*b).contains(&port))
}

pub fn ot_enabled(ot: &OtOptions, probe: &str) -> bool {
    ot.enabled(probe)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identified {
    pub name: String,
    pub detail: String,
    pub fields: Vec<(ObservationKey, String)>,
    pub probe: &'static str,
    /// Wyniki kolejnych zapytań OT wysłanych na ten port.
    pub attempts: Vec<(&'static str, CheckResult)>,
}

impl Identified {
    fn from(found: Found, entry: Option<&Entry>, port: u16) -> Self {
        let mut fields = found.fields;
        let mut detail = found.detail;
        let name = entry.map(|e| e.service.clone()).unwrap_or_default();
        if let Some(e) = entry {
            if let Some(v) = &e.vendor
                && !fields.iter().any(|(k, _)| *k == ObservationKey::Vendor)
            {
                fields.push((ObservationKey::Vendor, v.clone()));
            }
            if !e.ports.is_empty() && !e.hints(port) {
                detail = format!("{detail} · port niestandardowy");
            }
        }
        Self {
            name,
            detail,
            fields,
            probe: found.probe,
            attempts: Vec::new(),
        }
    }
}

struct Session<'a> {
    api: &'a dyn NetApi,
    slot: &'a Slot<'a>,
    source: IpAddr,
    target: SocketAddr,
    cancelled: &'a dyn Fn() -> bool,
    conn: Option<Box<dyn TcpSession>>,
    deadline: Instant,
    last: Vec<u8>,
    closed: bool,
    /// Ostatnia próba połączenia się nie powiodła.
    failed: bool,
}

impl Session<'_> {
    fn connect(&mut self) -> bool {
        if self.conn.is_some() {
            return true;
        }
        let Some(period) = self.slot.period() else {
            return false;
        };
        if (self.cancelled)() || !tcp::wait_connect(self.slot, period) {
            return false;
        }
        match self
            .api
            .tcp_connect(self.source, self.target, tcp::TIMEOUT, self.cancelled)
        {
            Ok(TcpOutcome::Open(conn)) => {
                self.conn = Some(conn);
                self.closed = false;
                self.failed = false;
                true
            }
            _ => {
                self.failed = true;
                false
            }
        }
    }

    fn close(&mut self) {
        if let Some(conn) = self.conn.take() {
            let _ = self.slot.wait(&tcp::CLOSE);
            conn.close();
        }
    }
}

impl Exchange for Session<'_> {
    fn ask(&mut self, request: &[u8], wait: Duration, done: &dyn Fn(&[u8]) -> bool) -> Vec<u8> {
        let mut buf = Vec::new();
        if self.closed || !self.connect() {
            return buf;
        }
        let Some(conn) = self.conn.as_mut() else {
            return buf;
        };
        if !request.is_empty()
            && (!self.slot.wait(&[Duration::ZERO]) || conn.send(request).is_err())
        {
            return buf;
        }
        let until = (Instant::now() + wait).min(self.deadline);
        let mut chunk = vec![0u8; 16 * 1024];
        while buf.len() < LIMIT && !done(&buf) {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() || (self.cancelled)() {
                break;
            }
            match conn.recv(&mut chunk, left, self.cancelled) {
                Ok(Some(0)) | Err(_) => {
                    self.closed = true;
                    break;
                }
                Ok(Some(n)) => {
                    buf.extend_from_slice(&chunk[..n.min(LIMIT - buf.len())]);
                    if !self.slot.wait(&[Duration::ZERO]) {
                        break;
                    }
                }
                Ok(None) => break,
            }
        }
        if !buf.is_empty() {
            self.last.clone_from(&buf);
        }
        buf
    }
}

fn http(x: &mut dyn Exchange, t: &Target) -> Option<(Found, &'static Entry)> {
    let page = web::fetch(x, t);
    let (entry, _) = CATALOG.matching("http", t.port, &page)?;
    let (detail, fields) = web::summary(&page)?;
    let mut found = Found::new("http", detail);
    found.fields = fields;
    Some((found, entry))
}

pub fn identify(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    source: IpAddr,
    target: SocketAddr,
    ot: &OtOptions,
    legacy_tls: bool,
    cancelled: &dyn Fn() -> bool,
) -> Option<Identified> {
    let port = target.port();
    let t = Target {
        ip: target.ip(),
        port,
        source,
    };
    let mut s = Session {
        api,
        slot,
        source,
        target,
        cancelled,
        conn: None,
        deadline: Instant::now() + BANNER_WAIT + PORT_BUDGET,
        last: Vec::new(),
        closed: false,
        failed: false,
    };
    let mut attempts = Vec::new();
    let result = run(&mut s, &t, ot, &mut attempts);
    s.close();
    if cancelled() && result.is_none() {
        return None;
    }
    let mut id = result.unwrap_or_else(|| unknown(&s.last, port, ot));
    id.attempts = attempts;
    // Sprawdzenie starych wersji TLS: osobne połączenie z ClientHello TLS 1.0, tylko gdy
    // port mówi TLS i profil na to pozwala. Mieści się w budżecie portu.
    if legacy_tls
        && id.probe == "tls"
        && !id.detail.contains("TLS 1.0")
        && !id.detail.contains("TLS 1.1")
        && !cancelled()
        && Instant::now() < s.deadline
    {
        s.closed = false;
        s.last.clear();
        if let Some(v) = probes::tls::accepts_legacy(&mut s) {
            let name = probes::tls::version_name(v);
            id.detail = format!("{} · akceptuje {name}", id.detail);
            id.fields
                .push((ObservationKey::Tls, format!("legacy_tls {}", &name[4..])));
        }
        s.close();
    }
    Some(id)
}

/// Ręczne sprawdzenie: jedno zapytanie wybranego protokołu OT na porcie
/// (Modbus może powtórzyć je dla jednostki 1), bez banera, TLS i HTTP.
pub fn check(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    source: IpAddr,
    target: SocketAddr,
    probe: &str,
    cancelled: &dyn Fn() -> bool,
) -> (Option<Identified>, CheckResult) {
    let probe = if probe == "opc_ua" { "opcua" } else { probe };
    let Some(probe) = OT_ORDER.iter().copied().find(|p| *p == probe) else {
        return (None, CheckResult::Skipped);
    };
    let t = Target {
        ip: target.ip(),
        port: target.port(),
        source,
    };
    let mut s = Session {
        api,
        slot,
        source,
        target,
        cancelled,
        conn: None,
        deadline: Instant::now() + PORT_BUDGET,
        last: Vec::new(),
        closed: false,
        failed: false,
    };
    let result = attempt(&mut s, &t, probe);
    s.close();
    result
}

/// Jedno zapytanie OT z opisem wyniku: rozpoznanie, brak odpowiedzi,
/// zamknięte połączenie albo nierozpoznana odpowiedź.
fn attempt(
    s: &mut Session<'_>,
    t: &Target,
    probe: &'static str,
) -> (Option<Identified>, CheckResult) {
    let Some(query) = probes::tcp(probe) else {
        return (None, CheckResult::Skipped);
    };
    let before = std::mem::take(&mut s.last);
    s.closed = false;
    let hit = query(s, t).map(|found| {
        let entry = CATALOG.named(found.probe, t.port);
        Identified::from(found, entry, t.port)
    });
    let result = match &hit {
        Some(id) => CheckResult::Found(if id.name.is_empty() {
            id.detail.clone()
        } else {
            id.name.clone()
        }),
        None if s.failed => CheckResult::PortClosed,
        None if !s.last.is_empty() => CheckResult::Unrecognised(probes::sample(&s.last)),
        None if s.closed => CheckResult::Closed,
        None => CheckResult::NoAnswer,
    };
    if s.last.is_empty() {
        s.last = before;
    }
    (hit, result)
}

fn run(
    s: &mut Session<'_>,
    t: &Target,
    ot: &OtOptions,
    attempts: &mut Vec<(&'static str, CheckResult)>,
) -> Option<Identified> {
    let port = t.port;
    let mut plan: Vec<&str> = OT_ORDER
        .iter()
        .copied()
        .filter(|probe| ot_enabled(ot, probe) && ot.allows(probe, port))
        .collect();
    // Na chronionym porcie nie próbuj innych protokołów, nawet po braku odpowiedzi.
    if plan.is_empty() {
        if ot_port(port) {
            return None;
        }
        let banner = s.ask(&[], BANNER_WAIT, &|b| b.contains(&b'\n') || b.len() >= 512);
        if !banner.is_empty() {
            let (entry, version) = CATALOG.matching("banner", port, &banner)?;
            let detail = if version.is_empty() {
                // Pierwszy niepusty wiersz banera (FTP i inne wysyłają kilka).
                let clean = probes::strip_terminal(&banner);
                let line = clean
                    .split(|b| *b == b'\n')
                    .find(|l| !probes::text(l).is_empty())
                    .unwrap_or(&clean);
                probes::text(&line[..line.len().min(120)])
            } else {
                format!("{} {version}", entry.service)
            };
            return Some(Identified::from(
                Found::new("banner", detail),
                Some(entry),
                port,
            ));
        }
        let hinted = |e: &&Entry| e.transport == "tcp" && e.hints(port);
        let probe_only_hints = CATALOG
            .entries
            .iter()
            .filter(hinted)
            .all(|e| e.level == Level::Port)
            && CATALOG.entries.iter().any(|e| hinted(&e));
        if probe_only_hints {
            return None;
        }
        for e in CATALOG.entries.iter().filter(|e| {
            hinted(e) && e.level == Level::Safe && !matches!(e.probe.as_str(), "tls" | "http")
        }) {
            if !plan.contains(&e.probe.as_str()) {
                plan.push(e.probe.as_str());
            }
        }
        plan.extend(["tls", "http"]);
    }
    plan.dedup();
    for probe in plan.into_iter().take(ATTEMPTS) {
        if (s.cancelled)() || Instant::now() >= s.deadline {
            break;
        }
        if let Some(ot) = OT_ORDER.iter().copied().find(|p| *p == probe) {
            let (hit, result) = attempt(s, t, ot);
            s.close();
            attempts.push((ot, result));
            if hit.is_some() {
                return hit;
            }
            continue;
        }
        s.closed = false;
        let hit = if probe == "http" {
            http(s, t).map(|(f, e)| Identified::from(f, Some(e), port))
        } else {
            probes::tcp(probe).and_then(|f| f(s, t)).map(|found| {
                let entry = CATALOG.named(found.probe, port);
                Identified::from(found, entry, port)
            })
        };
        s.close();
        if hit.is_some() {
            return hit;
        }
    }
    None
}

fn unknown(last: &[u8], port: u16, ot: &OtOptions) -> Identified {
    let mut detail = "Otwarty port, usługa nieustalona".to_string();
    if !last.is_empty() {
        detail = format!("{detail} · {}", probes::sample(last));
    } else if ot_port(port) && OT_ORDER.iter().all(|p| !ot_enabled(ot, p)) {
        detail = format!("{detail} (zapytania OT wyłączone)");
    }
    if let Some(hint) = CATALOG.hint("tcp", port) {
        detail = format!("{detail} (podpowiedź: {})", hint.service);
        if hint.id == "smart-install" {
            detail = format!("{detail}, znany wektor ataku");
        }
    }
    Identified {
        detail,
        ..Identified::default()
    }
}

pub fn udp(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    source: IpAddr,
    ip: IpAddr,
    probe: &UdpProbe,
    request: &[u8],
    cancelled: &dyn Fn() -> bool,
) -> Option<(UdpReply, Option<Identified>)> {
    if !slot.wait(&[Duration::ZERO]) {
        return None;
    }
    let target = SocketAddr::new(ip, probe.port);
    let reply = api
        .udp_exchange(source, target, request, UDP_WAIT, cancelled)
        .ok()?;
    let found = match &reply {
        UdpReply::Data(data) => (probe.parse)(data).map(|f| {
            let entry = CATALOG.named(f.probe, probe.port);
            Identified::from(f, entry, probe.port)
        }),
        _ => None,
    };
    Some((reply, found))
}
