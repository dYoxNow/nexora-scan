use crate::{model::*, scan::oui};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

impl HostClass {
    pub const ALL: [Self; 5] = [Self::It, Self::Ot, Self::Cctv, Self::Network, Self::Unknown];
    pub fn label_pl(self) -> &'static str {
        match self {
            Self::It => "IT",
            Self::Ot => "OT",
            Self::Cctv => "CCTV",
            Self::Network => "Sieć",
            Self::Unknown => "Nieznane",
        }
    }
}

#[derive(Default)]
pub struct Evidence<'a> {
    pub observations: Vec<&'a Observation>,
    pub services: Vec<&'a Service>,
}
impl Evidence<'_> {
    pub fn values(&self, key: ObservationKey) -> impl Iterator<Item = &str> {
        self.observations
            .iter()
            .filter(move |o| o.key == key)
            .map(|o| o.value.trim())
            .filter(|v| !v.is_empty())
    }
    pub fn first(&self, key: ObservationKey) -> &str {
        self.values(key).next().unwrap_or_default()
    }
}

pub fn index(scan: &Scan) -> BTreeMap<Uuid, Evidence<'_>> {
    let mut result = BTreeMap::<Uuid, Evidence>::new();
    for o in &scan.observations {
        result.entry(o.host_id).or_default().observations.push(o)
    }
    for s in &scan.services {
        result.entry(s.host_id).or_default().services.push(s)
    }
    for l in &scan.links {
        result.entry(l.a_host).or_default();
        result.entry(l.b_host).or_default();
    }
    result
}

#[derive(Clone, Debug)]
pub struct Review {
    pub scan: Scan,
    pub hosts: Vec<Host>,
}
impl Review {
    pub fn new(mut scan: Scan, known: &[Host]) -> Self {
        let mut vendors = Vec::new();
        for (host_id, e) in index(&scan) {
            if e.first(ObservationKey::Vendor).is_empty() {
                let owners = e
                    .values(ObservationKey::Mac)
                    .filter_map(oui::vendor)
                    .collect::<BTreeSet<_>>();
                if owners.len() == 1 {
                    vendors.push(Observation {
                        host_id,
                        source: Source::Oui,
                        key: ObservationKey::Vendor,
                        value: owners.first().unwrap().to_string(),
                        at: scan.started,
                    })
                }
            }
        }
        scan.observations.extend(vendors);
        let known = known.iter().map(|h| (h.id, h)).collect::<BTreeMap<_, _>>();
        let mut hosts = Vec::new();
        for (id, e) in index(&scan) {
            let mut h = Host::new(id, scan.started);
            if let Some(old) = known.get(&id) {
                h.copy_description(old);
                h.first_seen = old.first_seen.min(h.first_seen);
            }
            h.last_seen = e
                .observations
                .iter()
                .map(|o| o.at)
                .chain(e.services.iter().map(|s| s.at))
                .max()
                .unwrap_or(scan.started)
                .max(h.first_seen);
            hosts.push(h);
        }
        Self { scan, hosts }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn services_ports_and_vendors_never_assign_categories() {
        let id = Uuid::new_v4();
        let mut s = Scan::new(1, ScanStatus::Import);
        let check = |s: &Scan| Review::new(s.clone(), &[]).hosts[0].class;
        s.services.push(Service {
            host_id: id,
            proto: "tcp".into(),
            port: 502,
            state: PortState::Filtered,
            name: String::new(),
            banner: String::new(),
            at: 1,
        });
        assert_eq!(check(&s), HostClass::Unknown);
        s.services[0].state = PortState::Open;
        assert_eq!(check(&s), HostClass::Unknown);
        s.services[0].name = "HTTP".into();
        assert_eq!(check(&s), HostClass::Unknown);
        s.observations.push(Observation {
            host_id: id,
            source: Source::Table,
            key: ObservationKey::Vendor,
            value: "Cisco Systems".into(),
            at: 1,
        });
        assert_eq!(check(&s), HostClass::Unknown);
        s.services[0].name = "ONVIF".into();
        assert_eq!(check(&s), HostClass::Unknown);
        s.services[0].name = "OPC UA".into();
        assert_eq!(check(&s), HostClass::Unknown);
        assert!(s.services[0].banner.is_empty());
    }
    #[test]
    fn enrichment_is_idempotent_and_does_not_leak_future_hosts() {
        let mut scan = Scan::new(5, ScanStatus::Import);
        let id = Uuid::new_v4();
        scan.observations.push(Observation {
            host_id: id,
            source: Source::Table,
            key: ObservationKey::Mac,
            value: "28:6F:B9:00:00:01".into(),
            at: 5,
        });
        let first = Review::new(scan, &[Host::new(Uuid::new_v4(), 15)]);
        let second = Review::new(first.scan.clone(), &first.hosts);
        assert_eq!(second.hosts.len(), 1);
        assert_eq!(second.scan, first.scan);
        assert_eq!(second.scan.observations[1].source, Source::Oui);
    }
}

/// Podpowiedź systemu lub rodzaju urządzenia z dowodów skanu (B10). Program niczego
/// nie przypisuje sam: wynik jest tylko propozycją do przyjęcia przez operatora.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suggestion {
    pub os: String,
    pub kind: Option<Kind>,
    pub reasons: Vec<String>,
}

struct Rule {
    os: String,
    kind: Option<Kind>,
    conditions: Vec<Condition>,
    reason: String,
}

enum Condition {
    Os(regex::Regex),
    Service(regex::Regex),
    Vendor(regex::Regex),
    Ports(Vec<u16>),
    Ttl(u8),
    Snmp,
}

fn kind_of(text: &str) -> Option<Kind> {
    Some(match text {
        "network" => Kind::Network,
        "camera" => Kind::Camera,
        "controller" => Kind::Controller,
        "printer" => Kind::Printer,
        "server" => Kind::Server,
        _ => return None,
    })
}

fn rules() -> &'static [Rule] {
    static RULES: std::sync::OnceLock<Vec<Rule>> = std::sync::OnceLock::new();
    RULES.get_or_init(|| {
        include_str!("../assets/os_hints.tsv")
            .lines()
            .skip(1)
            .filter_map(|line| {
                let c: Vec<&str> = line.split('\t').collect();
                let [_, os, kind, conditions, reason] = c[..] else {
                    return None;
                };
                let conditions = conditions
                    .split('+')
                    .map(|t| {
                        Some(match t.split_once(['~', ':']) {
                            Some(("os", r)) => Condition::Os(regex::Regex::new(r).ok()?),
                            Some(("svc", r)) => Condition::Service(regex::Regex::new(r).ok()?),
                            Some(("vendor", r)) => Condition::Vendor(regex::Regex::new(r).ok()?),
                            Some(("port", p)) => Condition::Ports(
                                p.split(',').filter_map(|x| x.parse().ok()).collect(),
                            ),
                            Some(("ttl", v)) => Condition::Ttl(v.parse().ok()?),
                            None if t == "snmp" => Condition::Snmp,
                            _ => return None,
                        })
                    })
                    .collect::<Option<Vec<_>>>()?;
                Some(Rule {
                    os: os.to_owned(),
                    kind: kind_of(kind),
                    conditions,
                    reason: reason.to_owned(),
                })
            })
            .collect()
    })
}

/// TTL zaokrąglony w górę do 64, 128 albo 255.
pub fn ttl_class(ttl: u8) -> u8 {
    match ttl {
        0..=64 => 64,
        65..=128 => 128,
        _ => 255,
    }
}

fn os_family(os: &str) -> &str {
    os.split(['/', ' ']).next().unwrap_or(os)
}

pub fn suggest(e: &Evidence<'_>, ttl: Option<u8>) -> Option<Suggestion> {
    let ttl = ttl.map(ttl_class);
    let open = |ports: &[u16]| {
        e.services
            .iter()
            .any(|s| s.state == PortState::Open && ports.contains(&s.port))
    };
    let matched: Vec<&Rule> = rules()
        .iter()
        .filter(|r| {
            r.conditions.iter().all(|c| match c {
                Condition::Os(re) => e.values(ObservationKey::Os).any(|v| re.is_match(v)),
                Condition::Service(re) => e
                    .services
                    .iter()
                    .any(|s| s.state == PortState::Open && re.is_match(&s.banner)),
                Condition::Vendor(re) => e.values(ObservationKey::Vendor).any(|v| re.is_match(v)),
                Condition::Ports(p) => open(p),
                Condition::Ttl(t) => ttl == Some(*t),
                Condition::Snmp => {
                    e.values(ObservationKey::SnmpAccess).next().is_some()
                        || e.services
                            .iter()
                            .any(|s| s.port == 161 && s.state == PortState::Open)
                }
            })
        })
        .collect();
    // Sprzeczne dowody (różne rodziny systemów): bez podpowiedzi.
    let systems: Vec<&&Rule> = matched.iter().filter(|r| r.kind.is_none()).collect();
    if let Some(head) = systems.first()
        && systems
            .iter()
            .any(|r| os_family(&r.os) != os_family(&head.os))
    {
        return None;
    }
    let first = systems.first().copied().or(matched.first())?;
    let mut reasons: Vec<String> = matched
        .iter()
        .filter(|r| os_family(&r.os) == os_family(&first.os))
        .map(|r| r.reason.clone())
        .collect();
    reasons.dedup();
    Some(Suggestion {
        os: first.os.clone(),
        kind: matched.iter().find_map(|r| r.kind),
        reasons,
    })
}

#[cfg(test)]
mod hint_tests {
    use super::*;
    use uuid::Uuid;

    fn obs(key: ObservationKey, value: &str) -> Observation {
        Observation {
            host_id: Uuid::nil(),
            source: Source::Snmp,
            key,
            value: value.into(),
            at: 0,
        }
    }

    fn svc(port: u16, banner: &str) -> Service {
        Service {
            host_id: Uuid::nil(),
            proto: "tcp".into(),
            port,
            state: PortState::Open,
            name: String::new(),
            banner: banner.into(),
            at: 0,
        }
    }

    fn pick(
        observations: &[Observation],
        services: &[Service],
        ttl: Option<u8>,
    ) -> Option<Suggestion> {
        let e = Evidence {
            observations: observations.iter().collect(),
            services: services.iter().collect(),
        };
        suggest(&e, ttl)
    }

    #[test]
    fn ttl_is_rounded_up_to_the_usual_initial_values() {
        assert_eq!(
            [
                ttl_class(57),
                ttl_class(64),
                ttl_class(65),
                ttl_class(120),
                ttl_class(129),
                ttl_class(250)
            ],
            [64, 64, 128, 128, 255, 255]
        );
    }

    #[test]
    fn windows_from_smb_rdp_and_ttl() {
        let s = pick(&[], &[svc(445, ""), svc(3389, "")], Some(120)).unwrap();
        assert_eq!(s.os, "Windows");
        assert!(s.reasons[0].contains("TTL 128"));
        assert!(pick(&[], &[svc(445, "")], Some(120)).is_none());
    }

    #[test]
    fn linux_from_ssh_and_ttl_and_from_snmp_description() {
        assert_eq!(
            pick(&[], &[svc(22, "")], Some(60)).unwrap().os,
            "Linux/Unix"
        );
        let d = [obs(ObservationKey::Os, "Linux nas 5.10 #1 SMP")];
        assert_eq!(pick(&d, &[], None).unwrap().os, "Linux");
    }

    #[test]
    fn network_device_and_camera_and_controller_kinds() {
        let o = [obs(ObservationKey::SnmpAccess, "v2c · community #1")];
        let s = pick(&o, &[], Some(250)).unwrap();
        assert_eq!(s.kind, Some(Kind::Network));
        let o = [obs(ObservationKey::Vendor, "Hikvision Digital")];
        assert_eq!(
            pick(&o, &[svc(554, "")], None).unwrap().kind,
            Some(Kind::Camera)
        );
        assert_eq!(
            pick(&[], &[svc(502, "")], None).unwrap().kind,
            Some(Kind::Controller)
        );
    }

    #[test]
    fn contradicting_evidence_gives_no_hint() {
        let d = [obs(ObservationKey::Os, "Linux nas 5.10")];
        let services = [svc(445, ""), svc(3389, "")];
        assert!(pick(&d, &services, Some(128)).is_none());
    }

    #[test]
    fn no_evidence_gives_no_hint() {
        assert!(pick(&[], &[], None).is_none());
    }
}
