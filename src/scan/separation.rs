//! Test separacji segmentów (C4). Z bieżącego miejsca próbuje dosięgnąć znanych hostów
//! z innych segmentów: jedno ICMP i połączenie TCP na ich znane otwarte porty.
//! Bez zapytań OT, każdy pakiet przez `SafetyLimits`. Wynik to dowód osiągalności,
//! a nie ocena zgodności.

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{api::NetApi, icmp, rate::SafetyLimits, tcp};
use crate::{
    classify::{Review, index},
    model::{ObservationKey, PortState},
};

pub const MAX_HOSTS: usize = 10;
pub const MAX_PORTS: usize = 5;
/// Porty OT: host z taką usługą trafia na początek listy celów.
const OT_PORTS: [u16; 8] = [102, 502, 2404, 4840, 20000, 44818, 47808, 1911];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub segment: Uuid,
    pub host: Uuid,
    pub ip: Ipv4Addr,
    pub ports: Vec<u16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Isolated,
    Partial,
    Open,
    Unknown,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::Isolated => "odizolowany",
            Self::Partial => "częściowo",
            Self::Open => "otwarty",
            Self::Unknown => "nie do zbadania z tego miejsca",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cell {
    pub from: Uuid,
    pub to: Uuid,
    pub tested: usize,
    #[serde(default)]
    pub reachable_icmp: Vec<String>,
    #[serde(default)]
    pub reachable_tcp: Vec<String>,
    pub at: i64,
}

impl Cell {
    pub fn verdict(&self) -> Verdict {
        if self.tested == 0 {
            Verdict::Unknown
        } else if self.reachable_icmp.is_empty() && self.reachable_tcp.is_empty() {
            Verdict::Isolated
        } else if self.reachable_icmp.len() * 2 >= self.tested {
            Verdict::Open
        } else {
            Verdict::Partial
        }
    }

    /// Porty i hosty osiągnięte z tego segmentu, jako lista dowodów.
    pub fn reached(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .reachable_icmp
            .iter()
            .map(|ip| format!("{ip} (ICMP)"))
            .collect();
        out.extend(self.reachable_tcp.iter().cloned());
        out
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Matrix {
    pub v: u8,
    pub cells: Vec<Cell>,
}

pub fn meta_key(visit: Uuid) -> String {
    format!("visit.{visit}.separation")
}

impl Matrix {
    pub fn new(cells: Vec<Cell>) -> Self {
        Self { v: 1, cells }
    }

    pub fn parse(text: Option<&str>) -> Self {
        text.and_then(|t| serde_json::from_str(t).ok())
            .unwrap_or_default()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    pub fn cell(&self, from: Uuid, to: Uuid) -> Option<&Cell> {
        self.cells.iter().find(|c| c.from == from && c.to == to)
    }

    /// Pary osiągalne w formie dla reguły „brak separacji”: (z, do, osiągnięte).
    pub fn reachable(&self) -> Vec<(Uuid, Uuid, Vec<String>)> {
        self.cells
            .iter()
            .filter(|c| matches!(c.verdict(), Verdict::Partial | Verdict::Open))
            .map(|c| (c.from, c.to, c.reached()))
            .collect()
    }
}

/// Cele z jednego segmentu: bramy, hosty z usługami OT, potem reszta wg liczby portów.
pub fn targets_of(segment: Uuid, review: &Review) -> Vec<Target> {
    let mut found: Vec<(u8, usize, Target)> = Vec::new();
    for (host, e) in index(&review.scan) {
        let Some(ip) = e
            .values(ObservationKey::Ip)
            .find_map(|v| v.parse::<Ipv4Addr>().ok())
        else {
            continue;
        };
        let mut ports: Vec<u16> = e
            .services
            .iter()
            .filter(|s| s.proto == "tcp" && s.state == PortState::Open)
            .map(|s| s.port)
            .collect();
        ports.sort_by_key(|p| (!OT_PORTS.contains(p), *p));
        ports.dedup();
        ports.truncate(MAX_PORTS);
        let gateway = e.values(ObservationKey::Gateway).next().is_some();
        let ot = ports.iter().any(|p| OT_PORTS.contains(p));
        let rank = u8::from(!gateway) + u8::from(!ot);
        found.push((
            rank,
            usize::MAX - ports.len(),
            Target {
                segment,
                host,
                ip,
                ports,
            },
        ));
    }
    found.sort_by_key(|(rank, ports, t)| (*rank, *ports, t.ip));
    found
        .into_iter()
        .take(MAX_HOSTS)
        .map(|(_, _, t)| t)
        .collect()
}

/// Wykonuje test z `source` do celów z innych segmentów niż `from`. Cele w podsieci
/// bieżącej karty są pomijane: wynik byłby niejednoznaczny, więc komórka dostaje `tested: 0`.
pub fn run(
    api: &dyn NetApi,
    limits: &SafetyLimits,
    source: Ipv4Net,
    from: Uuid,
    targets: &[Target],
    now: i64,
    cancelled: &dyn Fn() -> bool,
) -> Vec<Cell> {
    let mut cells: BTreeMap<Uuid, Cell> = BTreeMap::new();
    for t in targets.iter().filter(|t| t.segment != from) {
        let cell = cells.entry(t.segment).or_insert_with(|| Cell {
            from,
            to: t.segment,
            tested: 0,
            reachable_icmp: Vec::new(),
            reachable_tcp: Vec::new(),
            at: now,
        });
        if source.contains(&t.ip) || cancelled() {
            continue;
        }
        let Some(slot) = limits.try_acquire(t.host) else {
            continue;
        };
        cell.tested += 1;
        if let Some(Ok(Some(_))) = icmp::probe_counted(api, &slot, source.addr(), t.ip, 1) {
            cell.reachable_icmp.push(t.ip.to_string());
        }
        for port in &t.ports {
            let target = SocketAddr::new(IpAddr::V4(t.ip), *port);
            if let Some(Ok(PortState::Open)) =
                tcp::probe(api, &slot, IpAddr::V4(source.addr()), target, cancelled)
            {
                cell.reachable_tcp.push(format!("{}:{port}", t.ip));
            }
        }
    }
    cells.into_values().collect()
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, atomic::AtomicBool};

    use super::*;
    use crate::{
        model::{Observation, Scan, ScanStatus, Service, Source},
        scan::{
            fake::{FakeHost, FakeNet},
            plan::Profile,
        },
    };

    fn review(rows: &[(Ipv4Addr, &[u16])]) -> Review {
        let mut scan = Scan::new(1, ScanStatus::Complete);
        for (ip, ports) in rows {
            let host = Uuid::new_v5(&Uuid::NAMESPACE_OID, ip.to_string().as_bytes());
            scan.observations.push(Observation {
                host_id: host,
                source: Source::Arp,
                key: ObservationKey::Ip,
                value: ip.to_string(),
                at: 1,
            });
            for p in *ports {
                scan.services.push(Service {
                    host_id: host,
                    proto: "tcp".into(),
                    port: *p,
                    state: PortState::Open,
                    name: String::new(),
                    banner: String::new(),
                    at: 1,
                });
            }
        }
        Review::new(scan, &[])
    }

    fn net(open: &[(Ipv4Addr, &[u16])]) -> FakeNet {
        let mut n = FakeNet::default();
        for (ip, ports) in open {
            n = n.with(
                ip.octets(),
                FakeHost {
                    icmp_ttl: None,
                    ports: ports.iter().map(|p| (*p, PortState::Open)).collect(),
                    ..FakeHost::default()
                },
            );
        }
        n
    }

    fn limits(profile: Profile) -> SafetyLimits {
        SafetyLimits::new(profile, Arc::new(AtomicBool::new(false)))
    }

    #[test]
    fn targets_put_ot_hosts_first_and_cap_ports_and_hosts() {
        let rows: Vec<(Ipv4Addr, Vec<u16>)> = (1..=14)
            .map(|i| {
                (
                    Ipv4Addr::new(10, 1, 0, i),
                    if i == 9 {
                        vec![80, 443, 22, 21, 23, 25, 502]
                    } else {
                        vec![80]
                    },
                )
            })
            .collect();
        let borrowed: Vec<(Ipv4Addr, &[u16])> =
            rows.iter().map(|(ip, p)| (*ip, p.as_slice())).collect();
        let t = targets_of(Uuid::nil(), &review(&borrowed));
        assert_eq!(t.len(), MAX_HOSTS);
        assert_eq!(t[0].ip, Ipv4Addr::new(10, 1, 0, 9));
        assert_eq!(t[0].ports.len(), MAX_PORTS);
        assert_eq!(t[0].ports[0], 502);
    }

    #[test]
    fn isolated_segment_reports_nothing_reachable() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let target = Ipv4Addr::new(10, 2, 0, 5);
        let targets = targets_of(b, &review(&[(target, &[80])]));
        let n = net(&[]);
        let cells = run(
            &n,
            &limits(Profile::ItStandard),
            "192.168.1.10/24".parse().unwrap(),
            a,
            &targets,
            7,
            &|| false,
        );
        assert_eq!(cells.len(), 1);
        assert_eq!(cells[0].tested, 1);
        assert_eq!(cells[0].verdict(), Verdict::Isolated);
    }

    #[test]
    fn one_open_port_is_partial_and_does_not_ask_ot_questions() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let rows: Vec<(Ipv4Addr, &[u16])> = (1..=4)
            .map(|i| (Ipv4Addr::new(10, 2, 0, i), &[502u16][..]))
            .collect();
        let targets = targets_of(b, &review(&rows));
        let n = net(&[(Ipv4Addr::new(10, 2, 0, 1), &[502])]);
        let cells = run(
            &n,
            &limits(Profile::ItStandard),
            "192.168.1.10/24".parse().unwrap(),
            a,
            &targets,
            7,
            &|| false,
        );
        assert_eq!(cells[0].verdict(), Verdict::Partial);
        assert_eq!(cells[0].reachable_tcp, vec!["10.2.0.1:502".to_owned()]);
        assert!(cells[0].reachable_icmp.is_empty());
        assert!(
            n.packets()
                .iter()
                .all(|p| p.kind != crate::scan::fake::Kind::Udp)
        );
    }

    #[test]
    fn target_in_the_local_subnet_is_not_testable() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let targets = targets_of(b, &review(&[(Ipv4Addr::new(192, 168, 1, 50), &[80])]));
        let cells = run(
            &net(&[]),
            &limits(Profile::ItStandard),
            "192.168.1.10/24".parse().unwrap(),
            a,
            &targets,
            7,
            &|| false,
        );
        assert_eq!(cells[0].tested, 0);
        assert_eq!(cells[0].verdict(), Verdict::Unknown);
    }

    #[test]
    fn matrix_round_trips_and_lists_only_reachable_pairs() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let cell = Cell {
            from: a,
            to: b,
            tested: 2,
            reachable_icmp: vec!["10.2.0.1".into()],
            reachable_tcp: vec![],
            at: 1,
        };
        let m = Matrix::new(vec![cell]);
        let back = Matrix::parse(Some(&m.to_json()));
        assert_eq!(back, m);
        assert_eq!(back.reachable().len(), 1);
        assert_eq!(back.cell(a, b).unwrap().verdict(), Verdict::Open);
        assert!(Matrix::parse(Some("śmieci")).cells.is_empty());
    }
}
