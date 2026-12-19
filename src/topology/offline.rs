use crate::{
    classify::{Review, index},
    model::*,
};
use ipnet::IpNet;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};
use uuid::Uuid;

pub use super::{Layout, View};

#[derive(Clone, Debug, Default)]
pub struct Group {
    pub subnet: String,
    pub gateways: BTreeSet<IpAddr>,
    pub hosts: BTreeSet<Uuid>,
}
#[derive(Clone, Debug, Default)]
pub struct Map {
    pub groups: Vec<Group>,
    pub links: Vec<Link>,
}
pub const NO_L2: &str =
    "Brak danych LLDP, CDP lub FDB w tym przeglądzie. Zaimportuj dane przełącznika.";
pub const NO_SNMP_L2: &str = "Mapa L2 niedostępna: brak odczytu SNMP z przełączników. Włącz SNMP w ustawieniach skanu z właściwą community albo zaimportuj dane przełącznika.";

fn parse_net(s: &str) -> Option<IpNet> {
    s.parse::<IpNet>().ok().map(|n| n.trunc())
}
fn set(confidence: Confidence, limit: Confidence) -> Confidence {
    use Confidence::*;
    match (confidence, limit) {
        (Undetermined, _) | (_, Undetermined) => Undetermined,
        (Probable, _) | (_, Probable) => Probable,
        _ => Confirmed,
    }
}
impl Map {
    pub fn from_review(r: &Review) -> Self {
        use ObservationKey::*;
        let mut groups = BTreeMap::<String, Group>::new();
        let scopes = r
            .scan
            .ranges
            .iter()
            .filter_map(|s| parse_net(s))
            .collect::<Vec<_>>();
        let by_id = index(&r.scan);
        for (&id, e) in &by_id {
            let declared = e.values(Prefix).filter_map(parse_net).collect::<Vec<_>>();
            let ips = e
                .values(Ip)
                .filter_map(|s| s.parse::<IpAddr>().ok())
                .collect::<BTreeSet<_>>();
            let mut keys = BTreeSet::new();
            for ip in ips {
                let net = declared
                    .iter()
                    .filter(|n| n.contains(&ip))
                    .max_by_key(|n| n.prefix_len())
                    .or_else(|| {
                        scopes
                            .iter()
                            .filter(|n| n.contains(&ip))
                            .max_by_key(|n| n.prefix_len())
                    });
                if let Some(net) = net {
                    keys.insert(Some(*net));
                } else {
                    keys.insert(None);
                }
            }
            if keys.is_empty() {
                keys.insert(None);
            }
            for key in keys {
                let subnet = key
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "Podsieć nieustalona".into());
                let group = groups.entry(subnet.clone()).or_insert_with(|| Group {
                    subnet,
                    ..Default::default()
                });
                group.hosts.insert(id);
                for ip in e.values(Gateway).filter_map(|s| s.parse::<IpAddr>().ok()) {
                    if key.is_some_and(|net| net.contains(&ip)) {
                        group.gateways.insert(ip);
                    }
                }
            }
        }
        let mut links = Vec::new();
        let mut peers: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
        for l in &r.scan.links {
            if l.a_host == l.b_host {
                continue;
            }
            if matches!(l.kind, LinkKind::Lldp | LinkKind::Cdp) {
                for (id, p, b, q) in [
                    (l.a_host, &l.a_port, l.b_host, &l.b_port),
                    (l.b_host, &l.b_port, l.a_host, &l.a_port),
                ] {
                    peers.entry((id, p)).or_default().insert((b, q));
                }
            }
        }
        for l in &r.scan.links {
            if l.a_host == l.b_host {
                continue;
            }
            let mut link = l.clone();
            let limit = match l.kind {
                LinkKind::Segment => Confidence::Undetermined,
                LinkKind::Fdb if l.a_port.trim().is_empty() => Confidence::Undetermined,
                LinkKind::Fdb => Confidence::Probable,
                _ if l.a_port.trim().is_empty()
                    || l.b_port.trim().is_empty()
                    || peers[&(l.a_host, &l.a_port)].len() > 1
                    || peers[&(l.b_host, &l.b_port)].len() > 1 =>
                {
                    Confidence::Undetermined
                }
                _ => Confidence::Confirmed,
            };
            link.confidence = set(l.confidence, limit);
            links.push(link);
        }
        Self {
            groups: groups.into_values().collect(),
            links,
        }
    }

    pub fn edges(&self, view: View) -> &[Link] {
        match view {
            View::L3 | View::Zones => &[],
            View::L2 => &self.links,
        }
    }
    pub fn placement(
        &self,
        layout: Layout,
        pins: &BTreeMap<Uuid, [f32; 2]>,
    ) -> BTreeMap<Uuid, [f32; 2]> {
        let mut parents = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for l in &self.links {
            ids.extend([l.a_host, l.b_host]);
            parents.insert(l.a_host);
            if matches!(l.kind, LinkKind::Lldp | LinkKind::Cdp) {
                parents.insert(l.b_host);
            }
        }
        let mut positions = BTreeMap::new();
        let mut row = 0;
        for layer in [&parents, &ids] {
            let mut col = 0usize;
            for &id in layer {
                if positions.contains_key(&id) {
                    continue;
                }
                let pos = [(col % 5) as f32 * 198., (row + col / 5) as f32 * 110.];
                let pinned = pins
                    .get(&id)
                    .filter(|p| layout == Layout::Manual && p.iter().all(|v| v.is_finite()));
                positions.insert(id, pinned.copied().unwrap_or(pos));
                col += 1;
            }
            row += col.div_ceil(5);
        }
        positions
    }
}

pub fn confidence(c: Confidence) -> &'static str {
    match c {
        Confidence::Confirmed => "potwierdzone",
        Confidence::Probable => "prawdopodobne",
        Confidence::Undetermined => "nieustalone",
    }
}
pub fn relation(l: &Link) -> String {
    match l.kind {
        LinkKind::Fdb => format!("FDB · widoczny przez port {}", l.a_port),
        LinkKind::Segment => "Segment nieustalony".into(),
        LinkKind::Lldp | LinkKind::Cdp => format!(
            "{} · {} ↔ {}",
            if l.kind == LinkKind::Lldp {
                "LLDP"
            } else {
                "CDP"
            },
            l.a_port,
            l.b_port
        ),
    }
}

pub fn from_switches(scan: &mut Scan, rows: &crate::domain::Register, at: i64) {
    use crate::{
        domain::{Local, Strength},
        scan::oui,
    };
    let graph = super::derive(scan.id, rows, &Local::default(), at);
    let segments = graph
        .links
        .iter()
        .filter(|l| l.kind == "segment")
        .map(|l| (l.b, l))
        .collect::<BTreeMap<_, _>>();
    let mut recorded = BTreeSet::new();
    for l in &graph.links {
        let (mut kind, src) = match l.kind.as_str() {
            "LLDP" => (LinkKind::Lldp, Source::Lldp),
            "CDP" => (LinkKind::Cdp, Source::Cdp),
            "FDB" => (LinkKind::Fdb, Source::Table),
            _ => continue,
        };
        let mut a = l.a;
        let mut port = l.port_a.clone();
        let confidence = if let Some(s) = segments.get(&a) {
            a = s.a;
            port.clone_from(&s.port_a);
            kind = LinkKind::Segment;
            Confidence::Undetermined
        } else if !l.conflicts.is_empty() {
            Confidence::Undetermined
        } else if kind == LinkKind::Fdb {
            if l.details.contains_key("last_observation") {
                Confidence::Probable
            } else {
                Confidence::Undetermined
            }
        } else {
            match l.confidence {
                Strength::Strong => Confidence::Confirmed,
                Strength::Probable => Confidence::Probable,
                _ => Confidence::Undetermined,
            }
        };
        for host_id in [a, l.b] {
            let name = graph.name(host_id);
            let (key, value) = match oui::mac(name) {
                Some(bytes) => (ObservationKey::Mac, oui::format_mac(bytes)),
                None => (ObservationKey::Name, name.to_string()),
            };
            if recorded.insert(host_id) {
                scan.observations.push(Observation {
                    host_id,
                    source: src,
                    key,
                    value,
                    at: l.at,
                });
                if !l.domain.is_empty() {
                    scan.observations.push(Observation {
                        host_id,
                        source: src,
                        key: ObservationKey::Segment,
                        value: l.domain.clone(),
                        at: l.at,
                    });
                }
                if host_id == l.b
                    && src == Source::Table
                    && let Some(v) = l.details.get("vlan").filter(|v| !v.is_empty())
                {
                    scan.observations.push(Observation {
                        host_id,
                        source: src,
                        key: ObservationKey::Vlan,
                        value: v.clone(),
                        at: l.at,
                    });
                }
            }
        }
        scan.links.push(Link {
            a_host: a,
            a_port: port,
            b_host: l.b,
            b_port: l.port_b.clone(),
            kind,
            confidence,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn switch_records_need_reciprocity_and_keep_unknown_segments() {
        use crate::domain::{Record, Register, fields};
        let mut data = Register::default();
        for (from, to, a, b) in [("A", "B", "1", "2"), ("B", "A", "2", "1")] {
            let id = Uuid::new_v4();
            data.records.insert(
                id,
                Record {
                    id,
                    section: "lldp".into(),
                    at: 1000,
                    domain: "hall".into(),
                    data: fields([
                        ("from", from),
                        ("to", to),
                        ("port_a", a),
                        ("port_b", b),
                        ("ttl", "120"),
                    ]),
                    ..Default::default()
                },
            );
        }
        for mac in ["00:11:22:33:44:55", "00:11:22:33:44:56"] {
            let id = Uuid::new_v4();
            data.records.insert(
                id,
                Record {
                    id,
                    section: "fdb".into(),
                    at: 1000,
                    domain: "hall".into(),
                    data: fields([
                        ("device", "B"),
                        ("port", "3"),
                        ("mac", mac),
                        ("vlan", "10"),
                        ("state", "learned"),
                    ]),
                    ..Default::default()
                },
            );
        }
        let mut scan = Scan::new(1000, ScanStatus::Import);
        from_switches(&mut scan, &data, 1000);
        let r = Review::new(scan, &[]);
        assert_eq!(r.hosts.len(), 4);
        let map = Map::from_review(&r);
        assert_eq!(
            map.links
                .iter()
                .filter(|l| l.kind == LinkKind::Lldp && l.confidence == Confidence::Confirmed)
                .count(),
            1
        );
        assert_eq!(
            map.links
                .iter()
                .filter(|l| l.kind == LinkKind::Segment && l.confidence == Confidence::Undetermined)
                .count(),
            2
        );
    }

    #[test]
    fn no_invented_cables_and_no_guessed_gateway() {
        let mut s = Scan::new(1, ScanStatus::Import);
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        for (key, value) in [
            (ObservationKey::Ip, "192.0.2.1"),
            (ObservationKey::Prefix, "192.0.2.1/26"),
        ] {
            s.observations.push(Observation {
                host_id: a,
                key,
                value: value.into(),
                source: Source::Table,
                at: 1,
            })
        }
        let m = Map::from_review(&Review::new(s.clone(), &[]));
        assert_eq!(m.groups[0].subnet, "192.0.2.0/26");
        assert!(m.groups[0].gateways.is_empty());
        assert!(m.edges(View::L2).is_empty());
        let mut l = Link {
            a_host: a,
            b_host: b,
            kind: LinkKind::Fdb,
            a_port: "P1".into(),
            b_port: "P2".into(),
            confidence: Confidence::Confirmed,
        };
        s.links.push(l.clone());
        l.kind = LinkKind::Lldp;
        s.links.push(l.clone());
        l.b_host = Uuid::new_v4();
        s.links.push(l);
        let m = Map::from_review(&Review::new(s, &[]));
        assert!(m.edges(View::L3).is_empty());
        assert_eq!(m.links[0].confidence, Confidence::Probable);
        assert!(
            m.links[1..]
                .iter()
                .all(|l| l.confidence == Confidence::Undetermined)
        );
        assert_eq!(
            m.placement(Layout::Manual, &[(a, [1., 2.])].into())[&a],
            [1., 2.]
        );
        assert_eq!(m.placement(Layout::Layered, &Default::default()).len(), 3);
    }
}
