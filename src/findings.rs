//! Ustalenia bezpieczeństwa liczone z danych przeglądu (C1). Wynik nie jest zapisywany:
//! zapisywane są tylko decyzje operatora (zaakceptowane ryzyko, fałszywy alarm).
//! Program dostarcza dowody; nie potwierdza zgodności z UKSC ani NIS2.
use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{Host, HostClass, ObservationKey, PortState, Scan};
use crate::segments::{self, Segment, SegmentKind};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "Krytyczne",
            Severity::High => "Wysokie",
            Severity::Medium => "Średnie",
            Severity::Low => "Niskie",
            Severity::Info => "Informacyjne",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" => Severity::Medium,
            "low" => Severity::Low,
            "info" => Severity::Info,
            _ => return None,
        })
    }

    fn raised(self) -> Self {
        match self {
            Severity::Info => Severity::Low,
            Severity::Low => Severity::Medium,
            Severity::Medium => Severity::High,
            _ => Severity::Critical,
        }
    }
}

/// Litery art. 21 ust. 2 dyrektywy NIS2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Nis2 {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
    I,
    J,
}

impl Nis2 {
    pub fn label(self) -> &'static str {
        match self {
            Nis2::A => "polityki analizy ryzyka i bezpieczeństwa systemów",
            Nis2::B => "obsługa incydentów",
            Nis2::C => "ciągłość działania i zarządzanie kryzysowe",
            Nis2::D => "bezpieczeństwo łańcucha dostaw",
            Nis2::E => {
                "bezpieczeństwo w nabywaniu, rozwoju i utrzymaniu systemów, w tym podatności"
            }
            Nis2::F => "ocena skuteczności środków zarządzania ryzykiem",
            Nis2::G => "podstawowe praktyki cyberhigieny i szkolenia",
            Nis2::H => "kryptografia i szyfrowanie",
            Nis2::I => "kontrola dostępu i zarządzanie aktywami",
            Nis2::J => "uwierzytelnianie wieloskładnikowe i bezpieczna łączność",
        }
    }

    pub fn letter(self) -> char {
        (b'a' + self as u8) as char
    }

    fn parse(c: &str) -> Option<Self> {
        Some(match c {
            "A" => Nis2::A,
            "B" => Nis2::B,
            "C" => Nis2::C,
            "D" => Nis2::D,
            "E" => Nis2::E,
            "F" => Nis2::F,
            "G" => Nis2::G,
            "H" => Nis2::H,
            "I" => Nis2::I,
            "J" => Nis2::J,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug)]
pub struct RuleInfo {
    pub id: String,
    pub severity: Severity,
    pub nis2: Vec<Nis2>,
    pub title: String,
    pub recommendation: String,
}

pub fn rules() -> &'static BTreeMap<String, RuleInfo> {
    static RULES: OnceLock<BTreeMap<String, RuleInfo>> = OnceLock::new();
    RULES.get_or_init(|| {
        include_str!("../assets/rules.tsv")
            .lines()
            .skip(1)
            .filter_map(|line| {
                let c: Vec<&str> = line.split('\t').collect();
                let [id, severity, nis2, title, recommendation] = c[..] else {
                    return None;
                };
                Some((
                    id.to_owned(),
                    RuleInfo {
                        id: id.to_owned(),
                        severity: Severity::parse(severity)?,
                        nis2: nis2.split(',').filter_map(Nis2::parse).collect(),
                        title: title.to_owned(),
                        recommendation: recommendation.to_owned(),
                    },
                ))
            })
            .collect()
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub rule: String,
    pub host: Uuid,
    pub segment: Uuid,
    pub port: Option<(String, u16)>,
    pub severity: Severity,
    pub title: String,
    pub evidence: String,
    pub recommendation: String,
    pub nis2: Vec<Nis2>,
}

impl Finding {
    /// Klucz decyzji i działań: reguła, host i port.
    pub fn key(&self) -> String {
        key(&self.rule, self.host, self.port.as_ref().map(|p| p.1))
    }
}

pub fn key(rule: &str, host: Uuid, port: Option<u16>) -> String {
    format!(
        "{rule}.{host}.{}",
        port.map(|p| p.to_string()).unwrap_or_default()
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionState {
    Accepted,
    FalsePositive,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub v: u8,
    pub state: DecisionState,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub by: String,
    pub at: i64,
}

impl Decision {
    pub fn new(state: DecisionState, note: &str, by: &str, at: i64) -> Self {
        Self {
            v: 1,
            state,
            note: note.trim().to_owned(),
            by: by.trim().to_owned(),
            at,
        }
    }
}

pub fn decision_meta_key(finding_key: &str) -> String {
    format!("finding.{finding_key}")
}

/// Dodatkowe dane potrzebne regułom spoza samego skanu.
#[derive(Default)]
pub struct Context<'a> {
    pub segments: &'a [Segment],
    /// Czas oceny (ms od epoki) do reguł o terminach certyfikatów.
    pub now: i64,
    /// Zmiany ważności lub wyłączenie reguły (`None`) z szablonu.
    pub overrides: BTreeMap<String, Option<Severity>>,
    /// Pary segmentów z macierzy separacji: (z, do, osiągalne porty).
    pub reachable: Vec<(Uuid, Uuid, Vec<String>)>,
    /// Hosty dopasowane w kilku segmentach: host → segmenty.
    pub bridges: BTreeMap<Uuid, Vec<Uuid>>,
    /// Podatności z bazy offline: host → (CVE, tytuł, ważność).
    pub vulns: Vec<(Uuid, String, String, Severity)>,
}

const REMOTE_PORTS: [(u16, u16, &str); 6] = [
    (5938, 5938, "TeamViewer"),
    (7070, 7070, "AnyDesk"),
    (21115, 21119, "RustDesk"),
    (6783, 6783, "Splashtop"),
    (8040, 8041, "ScreenConnect"),
    (5650, 5650, "Supremo"),
];

pub(crate) fn days_until(date: &str, now: i64) -> Option<i64> {
    let mut p = date.trim().split('-');
    let (y, m, d): (i64, i64, i64) = (
        p.next()?.parse().ok()?,
        p.next()?.parse().ok()?,
        p.next()?.parse().ok()?,
    );
    // Dni od 1970-01-01 (algorytm Howarda Hinnanta).
    let (y2, m2) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days - now.div_euclid(86_400_000))
}

fn after<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    text.split_once(marker).map(|(_, rest)| rest)
}

pub fn evaluate(scan: &Scan, hosts: &[Host], ctx: &Context<'_>) -> Vec<Finding> {
    let catalog = rules();
    let mut out = Vec::new();
    let segment_kind = |id: Uuid| {
        ctx.segments
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.kind)
            .unwrap_or_default()
    };
    let mut push = |rule: &str,
                    host: Uuid,
                    segment: Uuid,
                    port: Option<(&str, u16)>,
                    evidence: String,
                    severity: Option<Severity>| {
        let Some(info) = catalog.get(rule) else {
            return;
        };
        let severity = match ctx.overrides.get(rule) {
            Some(None) => return,
            Some(Some(s)) => *s,
            None => severity.unwrap_or(info.severity),
        };
        out.push(Finding {
            rule: rule.to_owned(),
            host,
            segment,
            port: port.map(|(p, n)| (p.to_owned(), n)),
            severity,
            title: info.title.clone(),
            evidence,
            recommendation: info.recommendation.clone(),
            nis2: info.nis2.clone(),
        });
    };

    for host in hosts {
        let segment = segments::of_host(scan, host.id);
        let services: Vec<_> = scan
            .services
            .iter()
            .filter(|s| s.host_id == host.id && s.state == PortState::Open)
            .collect();
        let open = |port: u16| services.iter().any(|s| s.port == port);
        let obs: Vec<_> = scan
            .observations
            .iter()
            .filter(|o| o.host_id == host.id)
            .collect();
        for s in &services {
            let proto = s.proto.as_str();
            let ev = format!("{}/{} {} {}", proto, s.port, s.name, s.banner)
                .trim()
                .to_owned();
            let at = Some((proto, s.port));
            match s.port {
                23 if proto == "tcp" => push("telnet", host.id, segment, at, ev.clone(), None),
                21 if proto == "tcp" => push("ftp", host.id, segment, at, ev.clone(), None),
                4786 => push("smart_install", host.id, segment, at, ev.clone(), None),
                8291 | 8728 | 8729 => push("winbox", host.id, segment, at, ev.clone(), None),
                5900..=5903 if proto == "tcp" => {
                    push("vnc_open", host.id, segment, at, ev.clone(), None)
                }
                _ => {}
            }
            if s.port == 80 && proto == "tcp" && !open(443) {
                let rule = if host.class == HostClass::Network {
                    "mgmt_http"
                } else {
                    "http_no_https"
                };
                push(rule, host.id, segment, at, ev.clone(), None);
            }
            if let Some((_, _, tool)) = REMOTE_PORTS
                .iter()
                .find(|(a, b, _)| (*a..=*b).contains(&s.port))
            {
                push(
                    "remote_tool",
                    host.id,
                    segment,
                    at,
                    format!("{tool}: {ev}"),
                    None,
                );
            }
            let banner = s.banner.as_str();
            if banner.contains("akceptuje TLS 1.0") || banner.contains("akceptuje TLS 1.1") {
                push("tls_legacy", host.id, segment, at, ev.clone(), None);
            }
            if banner.contains("RDP, standardowe szyfrowanie") || banner.trim() == "RDP, TLS" {
                push("rdp_no_nla", host.id, segment, at, ev.clone(), None);
            }
            if banner.starts_with("SMB1") || banner.starts_with("SMB 2.0.2") {
                push("smb_old", host.id, segment, at, ev.clone(), None);
            }
            if banner.contains("MQTT, połączenie bez hasła przyjęte") {
                push("mqtt_open", host.id, segment, at, ev.clone(), None);
            }
            if banner.contains("Redis, bez hasła") {
                push("redis_open", host.id, segment, at, ev.clone(), None);
            }
            if let Some(date) =
                after(banner, "ważny do ").map(|r| r.split([',', ' ']).next().unwrap_or_default())
                && ctx.now > 0
                && let Some(left) = days_until(date, ctx.now)
            {
                if left < 0 {
                    push("cert_expired", host.id, segment, at, ev.clone(), None);
                } else if left <= 30 {
                    push("cert_expiring", host.id, segment, at, ev.clone(), None);
                }
            }
            if banner.contains("samopodpisany") {
                push("cert_selfsigned", host.id, segment, at, ev.clone(), None);
            }
            if let Some(bits) = after(banner, "klucz RSA ")
                .and_then(|r| r.split([',', ' ']).next())
                .and_then(|n| n.parse::<u32>().ok())
                && bits < 2048
            {
                push("rsa_weak", host.id, segment, at, ev.clone(), None);
            }
            if host.class == HostClass::Ot
                && matches!(
                    segment_kind(segment),
                    SegmentKind::Vpn | SegmentKind::Routed
                )
                && crate::scan::service::ot_port(s.port)
            {
                push("ot_from_it", host.id, segment, at, ev.clone(), None);
            }
        }
        for o in obs.iter().filter(|o| o.key == ObservationKey::Tls) {
            if o.value.starts_with("TLS 1.0") || o.value.starts_with("TLS 1.1") {
                push("tls_legacy", host.id, segment, None, o.value.clone(), None);
            }
        }
        let access: Vec<&str> = obs
            .iter()
            .filter(|o| o.key == ObservationKey::SnmpAccess)
            .map(|o| o.value.as_str())
            .collect();
        if let Some(a) = access
            .iter()
            .find(|a| a.starts_with("v1") || a.starts_with("v2c"))
        {
            push(
                "snmp_community",
                host.id,
                segment,
                Some(("udp", 161)),
                format!("SNMP {a}"),
                None,
            );
        }
        if !access.is_empty() && !access.iter().any(|a| a.starts_with("v3")) {
            push(
                "snmp_no_v3",
                host.id,
                segment,
                Some(("udp", 161)),
                format!("SNMP {}", access[0]),
                None,
            );
        }
        if let Some(o) = obs.iter().find(|o| o.key == ObservationKey::Egress)
            && o.value.starts_with("jest")
            && host.class != HostClass::It
        {
            push("egress_open", host.id, segment, None, o.value.clone(), None);
        }
    }

    for (id, others) in &ctx.bridges {
        if others.len() < 2 {
            continue;
        }
        let names: Vec<String> = others
            .iter()
            .map(|s| segments::name_of(ctx.segments, *s))
            .collect();
        let network = hosts
            .iter()
            .find(|h| h.id == *id)
            .is_some_and(|h| h.class == HostClass::Network);
        push(
            "multi_segment",
            *id,
            others[0],
            None,
            format!("Segmenty: {}", names.join(", ")),
            Some(if network {
                Severity::Info
            } else {
                Severity::High
            }),
        );
    }
    for (from, to, ports) in &ctx.reachable {
        if ports.is_empty() {
            continue;
        }
        let host = hosts.first().map(|h| h.id).unwrap_or_default();
        push(
            "no_separation",
            host,
            *from,
            None,
            format!(
                "Z {} osiągalne w {}: {}",
                segments::name_of(ctx.segments, *from),
                segments::name_of(ctx.segments, *to),
                ports.join(", ")
            ),
            None,
        );
    }
    for (host, cve, title, severity) in &ctx.vulns {
        push(
            "vuln",
            *host,
            segments::of_host(scan, *host),
            None,
            format!("{cve}: {title}"),
            Some(*severity),
        );
    }
    // Nieoczekiwany serwer DHCP: oczekiwany adres z segmentu zeskanowanego hosta.
    for o in scan
        .observations
        .iter()
        .filter(|o| o.key == ObservationKey::Protocol && o.value == "DHCP serwer")
    {
        let segment = segments::of_host(scan, o.host_id);
        let expected = ctx
            .segments
            .iter()
            .find(|s| s.id == segment)
            .and_then(|s| s.expected_dhcp.clone())
            .filter(|e| !e.trim().is_empty());
        let ip = scan
            .observations
            .iter()
            .find(|x| x.host_id == o.host_id && x.key == ObservationKey::Ip)
            .map(|x| x.value.clone())
            .unwrap_or_default();
        if let Some(expected) = expected
            && expected.trim() != ip
        {
            push(
                "dhcp_unexpected",
                o.host_id,
                segment,
                None,
                format!("Serwer {ip}, oczekiwany {}", expected.trim()),
                None,
            );
        }
    }
    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.rule.cmp(&b.rule))
            .then(a.host.cmp(&b.host))
    });
    out.dedup_by(|a, b| a.key() == b.key());
    out
}

/// Podniesienie ważności dla podatności z listy KEV.
pub fn raise_for_kev(s: Severity, kev: bool) -> Severity {
    if kev { s.raised() } else { s }
}

#[cfg(test)]
mod tests;
