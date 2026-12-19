use super::api::Mac;
use super::arp;
use crate::model::{
    Host, Observation, ObservationKey, PortState, Scan, ScanStatus, Service, Source,
};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
};
use uuid::Uuid;

pub const CHANNEL: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Discovery,
    Ports,
    Services,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Warning {
    ProxyArp {
        mac: Mac,
        addresses: usize,
    },
    Tarpit,
    NoRoute,
    GatewayUnreachable(IpAddr),
    /// Zakres za bramą bez żadnej odpowiedzi: brama może nie znać tej sieci.
    SilentBehindGateway {
        range: String,
        gateway: IpAddr,
    },
    Io(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScanEvent {
    Stage(Stage),
    Started {
        targets: usize,
        skipped: u64,
        ports: Vec<u16>,
        /// Ile z `ports` dopisano z pól zapytań OT.
        ot_ports: usize,
        at: i64,
    },
    Progress {
        phase: Phase,
        done: usize,
        total: usize,
    },
    HostUp {
        ip: IpAddr,
        mac: Option<Mac>,
        via: Source,
        ttl: Option<u8>,
        gateway: Option<IpAddr>,
        /// Czas odpowiedzi ICMP albo do SYN-ACK/RST; brak dla ARP.
        rtt_ms: Option<u32>,
        /// Liczba prób ICMP do pierwszej odpowiedzi.
        attempts: Option<u32>,
        /// Wykryty w drugiej rundzie ICMP, po skanie portów.
        late: bool,
        at: i64,
    },
    /// Koniec fazy wykrywania (faza 1 skanu dwufazowego).
    DiscoveryDone {
        hosts: usize,
        /// Odpowiedzi ICMP lub ARP w pierwszej próbie.
        direct: usize,
        /// Odpowiedzi dopiero przy ponowieniu ICMP.
        retried: usize,
        /// Wykryte przez TCP (SYN-ACK lub RST).
        tcp: usize,
        silent: usize,
        seconds: u64,
        at: i64,
    },
    Port {
        target: SocketAddr,
        state: PortState,
        at: i64,
    },
    Service {
        probe: &'static str,
        target: SocketAddr,
        proto: &'static str,
        state: PortState,
        name: String,
        detail: String,
        fields: Vec<(ObservationKey, String)>,
        source: Source,
        at: i64,
    },
    EgressCheck(String),
    /// Adres spoza podsieci karty widoczny w odpowiedziach (inna adresacja w segmencie L2).
    Foreign {
        ip: IpAddr,
        via: &'static str,
    },
    /// Pojedyncza obserwacja hosta spoza sond usług (PTR, DHCP, podpowiedzi).
    Observed {
        ip: IpAddr,
        key: ObservationKey,
        value: String,
        source: Source,
        at: i64,
    },
    /// Wynik ręcznego sprawdzenia jednej pary port/protokół OT.
    OtChecked {
        target: SocketAddr,
        probe: &'static str,
        result: CheckResult,
    },
    Egress {
        station: IpAddr,
        report: super::egress::Report,
        at: i64,
    },
    Switch {
        ip: IpAddr,
        records: Vec<crate::domain::Record>,
        at: i64,
    },
    Warning {
        ip: Option<IpAddr>,
        warning: Warning,
    },
    Finished {
        status: ScanStatus,
        at: i64,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckResult {
    /// Rozpoznano usługę o tej nazwie.
    Found(String),
    NoAnswer,
    /// Port przy próbie połączenia nie był już otwarty.
    PortClosed,
    /// Pominięto, bo na porcie rozpoznano już inną usługę.
    Skipped,
    /// Serwer zamknął połączenie bez odpowiedzi (np. lista dozwolonych adresów).
    Closed,
    /// Przyszła odpowiedź, ale nie pasuje do protokołu (próbka bajtów).
    Unrecognised(String),
}

impl CheckResult {
    /// Opis wyniku zapytania OT do terminala.
    pub fn label(&self) -> String {
        match self {
            Self::Found(name) => format!("rozpoznano: {name}"),
            Self::NoAnswer => "brak odpowiedzi".into(),
            Self::PortClosed => "port nie jest już otwarty".into(),
            Self::Skipped => "pominięto".into(),
            Self::Closed => "serwer zamknął połączenie bez odpowiedzi".into(),
            Self::Unrecognised(sample) => format!("odpowiedź nierozpoznana: {sample}"),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Stage {
    /// Wykrywanie przez TCP dla tylu milczących adresów.
    TcpPing(usize),
    /// Zapytania PTR do DNS karty dla tylu hostów.
    Dns(usize),
    /// Druga runda ICMP znalazła tyle hostów; krótki skan ich portów.
    Late(usize),
    Multicast,
    Tcp(usize),
    Udp {
        hosts: usize,
        probes: Vec<&'static str>,
    },
    Switches(usize),
    Egress,
}

pub struct Recorder {
    scan: Scan,
    hosts: BTreeMap<IpAddr, Host>,
    switches: crate::domain::Register,
    pub warnings: Vec<(Option<IpAddr>, Warning)>,
    /// Inne adresacje widoczne w segmencie: adres i źródło (mDNS, ARP przełącznika…).
    pub foreign: BTreeMap<IpAddr, &'static str>,
    /// MAC sąsiadów IPv6 z tablicy systemu (B8), do połączenia z hostami IPv4.
    pub v6_macs: BTreeMap<IpAddr, Mac>,
}

impl Recorder {
    pub fn new(scan: Scan) -> Self {
        Self {
            scan,
            hosts: BTreeMap::new(),
            switches: crate::domain::Register::default(),
            warnings: Vec::new(),
            foreign: BTreeMap::new(),
            v6_macs: BTreeMap::new(),
        }
    }

    fn host(&mut self, ip: IpAddr, at: i64) -> Uuid {
        let scan = self.scan.id;
        let host = self
            .hosts
            .entry(ip)
            .or_insert_with(|| Host::new(Uuid::new_v5(&scan, ip.to_string().as_bytes()), at));
        host.last_seen = host.last_seen.max(at);
        host.id
    }

    /// Wiąże adresy IP hostów z MAC z tablic przełącznika: własny MAC
    /// przełącznika (chassis LLDP), adresy zarządzania sąsiadów LLDP i tablicę
    /// ARP. Bez tego przez łącze punkt‑punkt (VPN) host z IP i ten sam host
    /// z tablic przełącznika byłyby dwoma wierszami. Dodaje tylko jeden MAC na
    /// host i tylko hostom wykrytym w tym skanie.
    fn bind_switch_tables(&mut self, switch: IpAddr, records: &[crate::domain::Record], at: i64) {
        use crate::scan::oui;
        let mut pairs: Vec<(IpAddr, String, Source, String)> = Vec::new();
        if let Some(device) = records.first().map(|r| r.get("device"))
            && let Some(mac) = oui::mac(device)
        {
            pairs.push((switch, oui::format_mac(mac), Source::Lldp, String::new()));
        }
        for r in records.iter().filter(|r| r.section == "lldp") {
            if let (Ok(ip), Some(mac)) = (r.get("to_ip").parse::<IpAddr>(), oui::mac(r.get("to"))) {
                pairs.push((
                    ip,
                    oui::format_mac(mac),
                    Source::Lldp,
                    r.get("to_name").to_owned(),
                ));
            }
        }
        for r in records.iter().filter(|r| r.section == "arp") {
            if let (Ok(ip), Some(mac)) = (r.get("ip").parse::<IpAddr>(), oui::mac(r.get("mac")))
                && ip != switch
            {
                pairs.push((ip, oui::format_mac(mac), Source::Table, String::new()));
            }
        }
        for (ip, mac, source, name) in pairs {
            let Some(host_id) = self.hosts.get(&ip).map(|h| h.id) else {
                continue;
            };
            let has_mac = self
                .scan
                .observations
                .iter()
                .any(|o| o.host_id == host_id && o.key == ObservationKey::Mac);
            if !has_mac {
                self.scan.observations.push(Observation {
                    host_id,
                    source,
                    key: ObservationKey::Mac,
                    value: mac,
                    at,
                });
            }
            if !name.trim().is_empty() {
                self.scan.observations.push(Observation {
                    host_id,
                    source,
                    key: ObservationKey::Name,
                    value: name.trim().to_owned(),
                    at,
                });
            }
        }
    }

    pub fn push(&mut self, event: &ScanEvent) {
        match event {
            ScanEvent::Started { at, .. } => self.scan.started = *at,
            ScanEvent::HostUp {
                ip,
                mac,
                via,
                at,
                rtt_ms,
                attempts,
                ttl,
                ..
            } => {
                let host_id = self.host(*ip, *at);
                let mut observe = |key, value: String| {
                    self.scan.observations.push(Observation {
                        host_id,
                        source: *via,
                        key,
                        value,
                        at: *at,
                    })
                };
                observe(ObservationKey::Ip, ip.to_string());
                if let Some(mac) = mac {
                    observe(ObservationKey::Mac, arp::format(mac));
                }
                if let Some(rtt) = rtt_ms {
                    observe(ObservationKey::Rtt, rtt.to_string());
                }
                if let Some(n) = attempts {
                    observe(ObservationKey::Attempts, n.to_string());
                }
                if let Some(t) = ttl {
                    observe(ObservationKey::Ttl, t.to_string());
                }
            }
            ScanEvent::Port { target, state, at } => {
                let known = self.hosts.contains_key(&target.ip());
                if !known && *state == PortState::Filtered {
                    return;
                }
                let host_id = self.host(target.ip(), *at);
                if !known {
                    self.scan.observations.push(Observation {
                        host_id,
                        source: Source::Tcp,
                        key: ObservationKey::Ip,
                        value: target.ip().to_string(),
                        at: *at,
                    });
                }
                self.scan.services.push(Service {
                    host_id,
                    proto: "tcp".into(),
                    port: target.port(),
                    state: *state,
                    name: String::new(),
                    banner: String::new(),
                    at: *at,
                });
            }
            ScanEvent::Service {
                target,
                proto,
                state,
                name,
                detail,
                fields,
                source,
                at,
                ..
            } => {
                let known = self.hosts.contains_key(&target.ip());
                let host_id = self.host(target.ip(), *at);
                if !known {
                    self.scan.observations.push(Observation {
                        host_id,
                        source: *source,
                        key: ObservationKey::Ip,
                        value: target.ip().to_string(),
                        at: *at,
                    });
                }
                for (key, value) in fields {
                    self.scan.observations.push(Observation {
                        host_id,
                        source: *source,
                        key: *key,
                        value: value.clone(),
                        at: *at,
                    });
                }
                let row =
                    self.scan.services.iter_mut().find(|s| {
                        s.host_id == host_id && s.proto == *proto && s.port == target.port()
                    });
                match row {
                    Some(s) => {
                        s.state = *state;
                        s.name.clone_from(name);
                        s.banner.clone_from(detail);
                        s.at = *at;
                    }
                    None => self.scan.services.push(Service {
                        host_id,
                        proto: (*proto).into(),
                        port: target.port(),
                        state: *state,
                        name: name.clone(),
                        banner: detail.clone(),
                        at: *at,
                    }),
                }
            }
            ScanEvent::Observed {
                ip,
                key,
                value,
                source,
                at,
            } => {
                let known = self.hosts.contains_key(ip);
                let host_id = self.host(*ip, *at);
                if !known {
                    self.scan.observations.push(Observation {
                        host_id,
                        source: *source,
                        key: ObservationKey::Ip,
                        value: ip.to_string(),
                        at: *at,
                    });
                }
                self.scan.observations.push(Observation {
                    host_id,
                    source: *source,
                    key: *key,
                    value: value.clone(),
                    at: *at,
                });
            }
            ScanEvent::Warning { ip, warning } => self.warnings.push((*ip, warning.clone())),
            ScanEvent::Foreign { ip, via } => {
                self.foreign.entry(*ip).or_insert(via);
            }
            ScanEvent::Egress {
                station,
                report,
                at,
            } => {
                let known = self.hosts.contains_key(station);
                let host_id = self.host(*station, *at);
                if !known {
                    self.scan.observations.push(Observation {
                        host_id,
                        source: Source::Windows,
                        key: ObservationKey::Ip,
                        value: station.to_string(),
                        at: *at,
                    });
                }
                self.scan.observations.push(Observation {
                    host_id,
                    source: Source::Tcp,
                    key: ObservationKey::Egress,
                    value: report.value(),
                    at: *at,
                });
            }
            ScanEvent::Switch { ip, records, at } => {
                self.host(*ip, *at);
                self.bind_switch_tables(*ip, records, *at);
                for r in records {
                    self.switches.records.insert(r.id, r.clone());
                }
            }
            ScanEvent::Finished { status, at } => {
                self.scan.status = *status;
                self.scan.finished = Some(*at);
                if let Some(time) = self.switches.records.values().map(|r| r.at).max() {
                    crate::topology::offline::from_switches(&mut self.scan, &self.switches, time);
                }
            }
            ScanEvent::Progress { .. }
            | ScanEvent::DiscoveryDone { .. }
            | ScanEvent::Stage(_)
            | ScanEvent::EgressCheck(_)
            | ScanEvent::OtChecked { .. } => {}
        }
    }

    pub fn finish(mut self) -> (Scan, Vec<Host>) {
        self.merge_ipv6_by_mac();
        (self.scan, self.hosts.into_values().collect())
    }

    /// Sąsiad IPv6 z tym samym MAC co host IPv4 to ten sam host (B8): jego obserwacje,
    /// usługi i łącza przechodzą do hosta IPv4, a lista hostów ma jeden wiersz z oboma adresami.
    fn merge_ipv6_by_mac(&mut self) {
        let mac_of = |obs: &[Observation], id: Uuid| {
            obs.iter()
                .find(|o| o.host_id == id && o.key == ObservationKey::Mac)
                .map(|o| o.value.to_ascii_lowercase())
                .filter(|m| !m.is_empty())
        };
        let mut v4: BTreeMap<String, Uuid> = BTreeMap::new();
        for (ip, host) in &self.hosts {
            if ip.is_ipv4()
                && let Some(mac) = mac_of(&self.scan.observations, host.id)
            {
                v4.entry(mac).or_insert(host.id);
            }
        }
        let mut moved: BTreeMap<Uuid, Uuid> = BTreeMap::new();
        let mut gone = Vec::new();
        for (ip, host) in &self.hosts {
            if ip.is_ipv6()
                && let Some(target) = mac_of(&self.scan.observations, host.id)
                    .or_else(|| {
                        self.v6_macs
                            .get(ip)
                            .map(|m| arp::format(m).to_ascii_lowercase())
                    })
                    .and_then(|mac| v4.get(&mac).copied())
            {
                moved.insert(host.id, target);
                gone.push((*ip, host.last_seen));
            }
        }
        if moved.is_empty() {
            return;
        }
        for (ip, seen) in gone {
            if let Some(h) = self.hosts.remove(&ip)
                && let Some(target) = moved.get(&h.id)
                && let Some(t) = self.hosts.values_mut().find(|t| t.id == *target)
            {
                t.last_seen = t.last_seen.max(seen);
            }
        }
        let remap = |id: &mut Uuid| {
            if let Some(t) = moved.get(id) {
                *id = *t;
            }
        };
        // MAC sąsiada IPv6 jest już zapisany przy hoście IPv4.
        self.scan
            .observations
            .retain(|o| o.key != ObservationKey::Mac || !moved.contains_key(&o.host_id));
        for o in &mut self.scan.observations {
            remap(&mut o.host_id);
        }
        for svc in &mut self.scan.services {
            remap(&mut svc.host_id);
        }
        for l in &mut self.scan.links {
            remap(&mut l.a_host);
            remap(&mut l.b_host);
        }
    }
}

#[cfg(test)]
mod merge_tests {
    use super::*;

    fn up(ip: &str, mac: Option<Mac>) -> ScanEvent {
        ScanEvent::HostUp {
            ip: ip.parse().unwrap(),
            mac,
            via: Source::Windows,
            ttl: None,
            gateway: None,
            rtt_ms: None,
            attempts: None,
            late: false,
            at: 10,
        }
    }

    #[test]
    fn ipv6_neighbour_joins_the_ipv4_host_with_the_same_mac() {
        let mac = [0, 0x1b, 0x1b, 1, 2, 3];
        let mut r = Recorder::new(Scan::new(1, ScanStatus::Complete));
        r.push(&up("192.0.2.10", Some(mac)));
        r.push(&up("fe80::21b:1bff:fe01:203", Some(mac)));
        r.push(&up("fe80::1", Some([0, 0x1b, 0x1b, 9, 9, 9])));
        r.push(&up("192.0.2.11", None));
        let other = [0, 0x1b, 0x1b, 4, 5, 6];
        r.push(&up("192.0.2.12", Some(other)));
        r.push(&up("2001:db8::12", None));
        r.v6_macs.insert("2001:db8::12".parse().unwrap(), other);
        let (scan, hosts) = r.finish();
        assert_eq!(hosts.len(), 4, "IPv6 bez pary w IPv4 zostaje osobno");
        let paired = Uuid::new_v5(&scan.id, b"192.0.2.12");
        assert!(
            scan.observations
                .iter()
                .any(|o| o.host_id == paired && o.value == "2001:db8::12")
        );
        let v4 = Uuid::new_v5(&scan.id, b"192.0.2.10");
        let ips: Vec<&str> = scan
            .observations
            .iter()
            .filter(|o| o.host_id == v4 && o.key == ObservationKey::Ip)
            .map(|o| o.value.as_str())
            .collect();
        assert_eq!(ips, ["192.0.2.10", "fe80::21b:1bff:fe01:203"]);
        let macs = scan
            .observations
            .iter()
            .filter(|o| o.host_id == v4 && o.key == ObservationKey::Mac)
            .count();
        assert_eq!(macs, 1);
    }
}
