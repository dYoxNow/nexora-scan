use crate::domain::Adapter;
use anyhow::{Context, Result, ensure};
use ipnet::{Ipv4Net, Ipv6Net};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[cfg(test)]
mod tests;

#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
pub enum Profile {
    #[default]
    OtSafe,
    ItStandard,
    PassiveOnly,
    Custom(super::rate::Limits),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OtOptions {
    pub ports: BTreeMap<&'static str, Vec<u16>>,
    pub modbus: bool,
    pub sunspec: bool,
    pub s7: bool,
    pub mms: bool,
    pub opc_ua: bool,
    pub iec104: bool,
    pub dnp3: bool,
    pub enip: bool,
    pub bacnet: bool,
    pub fins: bool,
    pub fox: bool,
    pub knx: bool,
    pub coap: bool,
}

impl OtOptions {
    pub fn default_port(key: &str) -> Option<u16> {
        Some(match key {
            "modbus" | "sunspec" => 502,
            "s7" | "mms" => 102,
            "opc_ua" => 4840,
            "iec104" => 2404,
            "dnp3" => 20000,
            "enip" => 44818,
            "bacnet" => 47808,
            "fins" => 9600,
            "fox" => 1911,
            "knx" => 3671,
            "coap" => 5683,
            _ => return None,
        })
    }

    /// Usługi OT odpytywane po TCP (klucze jak w `OT_KEYS`).
    pub const TCP_KEYS: [&'static str; 9] = [
        "modbus", "sunspec", "s7", "mms", "opc_ua", "iec104", "dnp3", "enip", "fox",
    ];

    pub fn enabled(&self, key: &str) -> bool {
        match key {
            "modbus" => self.modbus,
            "sunspec" => self.sunspec,
            "s7" => self.s7,
            "mms" => self.mms,
            "opc_ua" | "opcua" => self.opc_ua,
            "iec104" => self.iec104,
            "dnp3" => self.dnp3,
            "enip" => self.enip,
            "bacnet" => self.bacnet,
            "fins" => self.fins,
            "fox" => self.fox,
            "knx" => self.knx,
            "coap" => self.coap,
            _ => false,
        }
    }

    /// Porty, na których wolno odpytać usługę: z pola albo domyślny.
    pub fn ports_for(&self, key: &str) -> Vec<u16> {
        let key = if key == "opcua" { "opc_ua" } else { key };
        match self.ports.get(key) {
            Some(ports) if !ports.is_empty() => ports.iter().copied().filter(|p| *p != 0).collect(),
            _ => Self::default_port(key).into_iter().collect(),
        }
    }

    /// Porty wpisane w polach włączonych usług TCP; trzeba je dopisać do skanu TCP.
    pub fn listed_tcp_ports(&self) -> BTreeSet<u16> {
        Self::TCP_KEYS
            .iter()
            .filter(|key| self.enabled(key))
            .filter_map(|key| self.ports.get(key))
            .flatten()
            .copied()
            .filter(|p| *p != 0)
            .collect()
    }

    pub fn allows(&self, key: &str, port: u16) -> bool {
        let key = if key == "opcua" { "opc_ua" } else { key };
        let Some(default) = Self::default_port(key) else {
            return false;
        };
        port != 0
            && match self.ports.get(key) {
                Some(ports) if !ports.is_empty() => ports.contains(&port),
                _ => port == default,
            }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ScanPlan {
    pub iface_guid: String,
    pub iface_luid: u64,
    pub ranges: Vec<String>,
    pub profile: Profile,
    pub confirmed_large: bool,
    pub ot: OtOptions,
    pub egress: bool,
    pub assume_up: bool,
    pub tcp_ports: Vec<u16>,
    pub full_tcp: Vec<IpAddr>,
    pub snmp: Snmp,
    pub identify: bool,
    /// Wykrywanie przez TCP i druga runda ICMP (B1).
    pub tcp_ping: bool,
    /// Nazwy PTR z DNS karty (B3).
    pub dns_names: bool,
    /// Dodatkowe sprawdzenie TLS 1.0 (B4).
    pub legacy_tls: bool,
    /// Porty UDP z listy operatora (B5).
    pub udp_ports: Vec<u16>,
    /// Sąsiedzi IPv6 karty LAN (B8): mDNS/LLMNR i tablica sąsiadów, jako cele /128.
    pub ipv6_neighbors: bool,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SnmpVersion {
    V1,
    V2c,
    V3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snmp {
    pub enabled: bool,
    /// Do 5 community, próbowane po kolei. Tylko w pamięci.
    pub communities: Vec<String>,
    /// Kolejność prób: v2c i v1 (community) oraz v3 (jeśli podano użytkownika).
    pub versions: Vec<SnmpVersion>,
    pub v3: Option<crate::scan::probes::snmpv3::Credentials>,
}

pub const MAX_COMMUNITIES: usize = 5;

impl Default for Snmp {
    fn default() -> Self {
        Self {
            enabled: true,
            communities: vec!["public".into()],
            versions: vec![SnmpVersion::V2c],
            v3: None,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Ipv6Evidence {
    pub iface_guid: String,
    pub iface_luid: u64,
    pub neighbors: BTreeSet<Ipv6Addr>,
    pub multicast_replies: BTreeSet<Ipv6Addr>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ScopeSummary {
    pub requested: u64,
    pub skipped: u64,
    pub warning: Option<&'static str>,
}

fn ipv4_prefixes(card: &Adapter) -> impl Iterator<Item = Ipv4Net> + '_ {
    card.ips
        .iter()
        .filter_map(|s| s.parse::<Ipv4Net>().ok())
        .filter(|n| {
            let ip = n.addr();
            !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !ip.is_broadcast()
        })
}

fn excluded(card: &Adapter) -> BTreeSet<Ipv4Addr> {
    let mut excluded = BTreeSet::from([Ipv4Addr::BROADCAST]);
    for prefix in ipv4_prefixes(card) {
        excluded.insert(prefix.addr());
        if prefix.prefix_len() <= 30 {
            excluded.extend([prefix.network(), prefix.broadcast()]);
        }
    }
    excluded
}

pub fn card_prefixes(card: &Adapter) -> Vec<Ipv4Net> {
    ipv4_prefixes(card).collect()
}

pub fn source_prefix(card: &Adapter) -> Option<Ipv4Net> {
    default_prefix(card)
}

fn default_prefix(card: &Adapter) -> Option<Ipv4Net> {
    ipv4_prefixes(card).min_by_key(|n| n.addr().is_link_local())
}

pub fn remote_prefix(card: &Adapter) -> Option<Ipv4Net> {
    let own = default_prefix(card)?;
    card.routes
        .iter()
        .filter_map(|r| r.parse::<Ipv4Net>().ok())
        .map(|n| n.trunc())
        .filter(|n| {
            (16..=30).contains(&n.prefix_len())
                && !n.addr().is_multicast()
                && !n.addr().is_loopback()
                && !n.addr().is_link_local()
                && !n.addr().is_broadcast()
        })
        .max_by_key(|n| (n.contains(&own.addr()), n.prefix_len()))
        .or_else(|| Ipv4Net::new(own.addr(), 24).ok().map(|n| n.trunc()))
}

impl ScanPlan {
    pub fn from_adapter(card: &Adapter) -> Self {
        Self {
            iface_guid: card.guid.clone(),
            iface_luid: card.luid,
            ranges: if card.point_to_point() {
                remote_prefix(card)
            } else {
                default_prefix(card)
            }
            .map(|p| p.trunc().to_string())
            .into_iter()
            .collect(),
            identify: true,
            ..Self::default()
        }
    }

    pub fn validate(&self, current: &Adapter, evidence: &Ipv6Evidence) -> Result<ScopeSummary> {
        ensure!(
            current.active()
                && !self.iface_guid.trim().is_empty()
                && self.iface_luid != 0
                && self.iface_guid == current.guid
                && self.iface_luid == current.luid,
            "Wybrana karta jest niedostępna lub zmieniła tożsamość."
        );
        if matches!(self.profile, Profile::Custom(_)) {
            ensure!(
                (1..=4096).contains(&self.tcp_ports.len()) && !self.tcp_ports.contains(&0),
                "Wybierz od 1 do 4096 portów TCP."
            );
        }
        let primary = default_prefix(current);
        let isolated = (current.gateways.is_empty() && !current.point_to_point())
            || primary.is_some_and(|p| p.addr().is_link_local());
        let warning = isolated.then_some("Brak DHCP lub kabel w izolowanej sieci");
        if self.profile == Profile::PassiveOnly {
            ensure!(
                !self.egress && self.ot == OtOptions::default(),
                "Tryb pasywny wyklucza sondy i test wyjścia."
            );
            return Ok(ScopeSummary {
                requested: 0,
                skipped: 0,
                warning,
            });
        }

        ensure!(!self.ranges.is_empty(), "Wybierz zakres ręcznie.");
        ensure!(
            current.addresses_ok,
            "Niepełny odczyt adresów wybranej karty."
        );
        let excluded = excluded(current);
        let mut requested = 0_u64;
        let mut skipped = 0_u64;
        for raw in &self.ranges {
            let raw = raw.trim();
            if raw.contains(':') {
                self.check_ipv6(raw, current, evidence)?;
                requested += 1;
            } else {
                ensure!(primary.is_some(), "Brak adresu IPv4 na wybranej karcie.");
                let (first, last, mut omit) = check_ipv4(raw, &excluded)?;
                let count = u64::from(u32::from(last)) - u64::from(u32::from(first)) + 1;
                ensure!(count <= 65536, "Zakres przekracza 65 536 adresów.");
                ensure!(
                    count < 65536 || !first.is_link_local(),
                    "Brak DHCP lub kabel w izolowanej sieci. Wybierz ręcznie zakres mniejszy niż /16."
                );
                omit.extend(excluded.range(first..=last).copied());
                requested += count;
                skipped += omit.len() as u64;
            }
            ensure!(
                requested <= 65536,
                "Łączny zakres przekracza 65 536 adresów."
            );
        }
        ensure!(
            !isolated || requested < 65536,
            "Brak DHCP lub kabel w izolowanej sieci. Wybierz ręcznie zakres mniejszy niż /16."
        );
        ensure!(
            requested <= 1024 || self.confirmed_large,
            "Ponad 1024 adresy. Potwierdź rozszerzony zakres."
        );
        ensure!(
            skipped < requested,
            "Zakres zawiera wyłącznie adresy wykluczone."
        );
        Ok(ScopeSummary {
            requested,
            skipped,
            warning,
        })
    }

    pub fn targets(&self, current: &Adapter, evidence: &Ipv6Evidence) -> Result<Vec<IpAddr>> {
        self.validate(current, evidence)?;
        if self.profile == Profile::PassiveOnly {
            return Ok(Vec::new());
        }
        let mut out = BTreeSet::new();
        let excluded = excluded(current);
        for raw in &self.ranges {
            let raw = raw.trim();
            if raw.contains(':') {
                let address = raw.split('/').next().unwrap_or(raw);
                out.insert(IpAddr::V6(
                    address.parse().context("Oczekiwano adresu IPv6.")?,
                ));
                continue;
            }
            let (first, last, omit) = check_ipv4(raw, &excluded)?;
            out.extend(
                (u32::from(first)..=u32::from(last))
                    .map(Ipv4Addr::from)
                    .filter(|ip| !omit.contains(ip) && !excluded.contains(ip))
                    .map(IpAddr::V4),
            );
        }
        Ok(out.into_iter().collect())
    }

    fn check_ipv6(&self, raw: &str, card: &Adapter, evidence: &Ipv6Evidence) -> Result<()> {
        let address = if raw.contains('/') {
            let prefix: Ipv6Net = raw.parse().context("Nieprawidłowy prefiks IPv6.")?;
            ensure!(
                prefix.prefix_len() == 128,
                "Przeglądanie zakresów IPv6 jest wyłączone."
            );
            prefix.addr()
        } else {
            raw.parse::<Ipv6Addr>()
                .context("Oczekiwano pojedynczego adresu IPv6.")?
        };
        let local = card.ips.iter().any(|s| {
            s.split(['/', '%'])
                .next()
                .and_then(|v| v.parse::<IpAddr>().ok())
                == Some(IpAddr::V6(address))
        });
        ensure!(
            !local
                && !address.is_multicast()
                && !address.is_unspecified()
                && !address.is_loopback()
                && address.to_ipv4_mapped().is_none()
                && self.iface_guid == evidence.iface_guid
                && self.iface_luid == evidence.iface_luid
                && (evidence.neighbors.contains(&address)
                    || evidence.multicast_replies.contains(&address)),
            "IPv6 wymaga wpisu sąsiada lub odpowiedzi multicast z wybranej karty."
        );
        Ok(())
    }
}

fn check_ipv4(
    raw: &str,
    excluded: &BTreeSet<Ipv4Addr>,
) -> Result<(Ipv4Addr, Ipv4Addr, BTreeSet<Ipv4Addr>)> {
    let mut omit = BTreeSet::new();
    let (first, last) = if let Some((a, b)) = raw.split_once('-') {
        (
            a.trim().parse().context("Błędny początek zakresu.")?,
            b.trim().parse().context("Błędny koniec zakresu.")?,
        )
    } else {
        let net: Ipv4Net = raw
            .parse()
            .context("Oczekiwano prefiksu IPv4 lub zakresu od-do.")?;
        if net.prefix_len() <= 30 {
            omit.extend([net.network(), net.broadcast()]);
        }
        (net.network(), net.broadcast())
    };
    ensure!(first <= last, "Odwrócony zakres adresów.");
    ensure!(
        !first.is_unspecified()
            && (last < Ipv4Addr::new(224, 0, 0, 0) || first > Ipv4Addr::new(239, 255, 255, 255)),
        "Adres nieokreślony lub zakres multicast."
    );
    ensure!(
        first != last || !excluded.contains(&first),
        "Adres lokalny, sieci lub rozgłoszeniowy."
    );
    Ok((first, last, omit))
}
