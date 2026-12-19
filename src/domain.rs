use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use time::OffsetDateTime;
pub use uuid::Uuid as Id;
pub type Fields = BTreeMap<String, String>;
pub type IdMap<T> = BTreeMap<Id, T>;
pub type Ids = BTreeSet<Id>;
pub type Time = i64;
pub const SCHEMA: u32 = 2;
pub fn now() -> Time {
    (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}
pub fn iso(t: Time) -> String {
    if t <= 0 {
        return String::new();
    }
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(t) * 1_000_000)
        .ok()
        .and_then(|d| {
            d.to_offset(offset()).format(time::macros::format_description!(
                "[year]-[month]-[day]T[hour]:[minute]:[second][offset_hour sign:mandatory]:[offset_minute]"
            ))
            .ok()
        })
        .unwrap_or_default()
}
pub fn offset() -> time::UtcOffset {
    static OFFSET: std::sync::OnceLock<time::UtcOffset> = std::sync::OnceLock::new();
    *OFFSET.get_or_init(|| {
        time::UtcOffset::from_whole_seconds(crate::system::utc_offset_seconds())
            .unwrap_or(time::UtcOffset::UTC)
    })
}
pub fn local(t: Time) -> String {
    if t <= 0 {
        return "—".into();
    }
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(t) * 1_000_000)
        .ok()
        .and_then(|d| {
            d.to_offset(offset())
                .format(time::macros::format_description!(
                    "[year]-[month]-[day] [hour]:[minute]"
                ))
                .ok()
        })
        .unwrap_or_default()
}
pub fn day(t: Time) -> String {
    iso(t).chars().take(10).collect()
}
pub fn clock(t: Time) -> String {
    iso(t).chars().skip(11).take(8).collect()
}
pub fn hash(bytes: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(bytes.as_ref()))
}
pub fn stable(base: Id, key: &str) -> Id {
    Id::new_v5(&base, key.as_bytes())
}
pub fn short(id: Id) -> String {
    id.simple().to_string()[..8].into()
}
pub fn clip(s: &str, n: usize) -> String {
    let mut it = s.char_indices();
    if let Some((pos, _)) = it.nth(n) {
        format!("{}…", &s[..pos])
    } else {
        s.into()
    }
}
pub fn split(s: &str) -> impl Iterator<Item = &str> {
    s.split([';', ',', '|', '\n'])
        .map(str::trim)
        .filter(|x| !x.is_empty())
}
pub fn field<'a>(f: &'a Fields, k: &str) -> &'a str {
    f.get(k).map(String::as_str).unwrap_or_default()
}
pub fn fields<const N: usize>(pairs: [(&str, &str); N]) -> Fields {
    pairs
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}
pub fn mac(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}
pub fn canon_mac(s: &str) -> Option<String> {
    let s: String = s
        .chars()
        .filter(|x| !matches!(x, ':' | '-' | '.' | ' '))
        .collect();
    if !matches!(s.len(), 12 | 16) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|s| String::from_utf8_lossy(s).to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join(":"),
    )
}

#[derive(
    Clone, Copy, Debug, Serialize, Deserialize, Default, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
pub enum Strength {
    Field,
    Strong,
    Probable,
    #[default]
    Unknown,
    Conflict,
}
impl Strength {
    pub fn label(self) -> &'static str {
        match self {
            Self::Field => "Potwierdzone terenowo",
            Self::Strong => "Silnie udokumentowane",
            Self::Probable => "Prawdopodobne",
            Self::Unknown => "Nieustalone",
            Self::Conflict => "Sprzeczne",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Adapter {
    pub guid: String,
    pub luid: u64,
    pub index: u32,
    pub v6_index: u32,
    pub name: String,
    pub description: String,
    pub kind: String,
    pub if_type: u32,
    pub physical: bool,
    pub status: u32,
    pub media: i32,
    pub speed: u64,
    pub tx_speed: u64,
    pub mtu: u32,
    pub mac: String,
    pub mac_len: u32,
    pub ips: Vec<String>,
    pub gateways: Vec<String>,
    pub dns: Vec<String>,
    /// Serwer DHCP z konfiguracji karty (odczyt z systemu, bez zapytań DHCP).
    pub dhcp: String,
    pub routes: Vec<String>,
    pub no_arp: bool,
    pub metric4: u32,
    pub metric6: u32,
    pub compartment: u32,
    pub ncsi: Option<i32>,
    pub addresses_ok: bool,
    pub at: Time,
}
impl Adapter {
    pub fn point_to_point(&self) -> bool {
        self.no_arp
            || matches!(self.if_type, 23 | 131)
            || (self.kind == "VPN" && self.gateways.is_empty())
            || self
                .ips
                .iter()
                .filter_map(|s| s.parse::<ipnet::Ipv4Net>().ok())
                .any(|n| n.prefix_len() == 32)
    }
    pub fn active(&self) -> bool {
        self.status == 1
    }
    pub fn state(&self) -> &'static str {
        match self.status {
            1 => "Up",
            2 => "Down",
            3 => "Testing",
            5 => "Dormant",
            6 => "NotPresent",
            7 => "LowerLayerDown",
            _ => "Unknown",
        }
    }
    pub fn net(&self) -> String {
        format!("if:{}:{}", self.guid, self.compartment)
    }
    pub fn key_matches(&self, guid: &str, index: u32, luid: u64) -> bool {
        self.guid == guid && self.index == index && self.luid == luid
    }
    pub fn owns(&self, ip: &str) -> bool {
        self.ips.iter().any(|a| a.split('/').next() == Some(ip))
    }
    pub fn prefix(&self, ip: &str) -> Option<String> {
        let addr = ip.split('%').next()?.parse::<std::net::IpAddr>().ok()?;
        self.ips
            .iter()
            .filter_map(|s| {
                let (a, len) = s.split_once('/')?;
                ipnet::IpNet::new(a.split('%').next()?.parse().ok()?, len.parse().ok()?).ok()
            })
            .filter(|n| n.contains(&addr))
            .max_by_key(|n| n.prefix_len())
            .map(|n| n.trunc().to_string())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Neighbor {
    pub guid: String,
    pub ip: String,
    pub mac: String,
    pub mac_len: u32,
    pub state: String,
    pub at: Time,
}
impl Neighbor {
    pub fn candidate(&self) -> bool {
        if matches!(self.state.as_str(), "Unreachable" | "Incomplete")
            || self.mac.is_empty()
            || self.mac == "00:00:00:00:00:00"
        {
            return false;
        }
        if self
            .mac
            .split(':')
            .next()
            .and_then(|b| u8::from_str_radix(b, 16).ok())
            .is_some_and(|b| b & 1 == 1)
        {
            return false;
        }
        self.ip
            .split('%')
            .next()
            .and_then(|ip| ip.parse::<std::net::IpAddr>().ok())
            .is_some_and(|ip| !ip.is_multicast() && !ip.is_unspecified() && !ip.is_loopback())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Route {
    pub guid: String,
    pub prefix: String,
    pub next_hop: String,
    pub metric: u32,
    pub protocol: i32,
    pub origin: i32,
    pub age: u32,
    pub at: Time,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Local {
    pub start: Time,
    pub end: Time,
    pub cards: Vec<Adapter>,
    pub lost: Vec<String>,
    pub neighbors: Vec<Neighbor>,
    pub routes: Vec<Route>,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Port {
    pub protocol: String,
    pub number: u16,
    pub state: String,
    pub reason: String,
    pub service: String,
    pub product: String,
    pub version: String,
    pub method: String,
    pub confidence: Option<u8>,
    pub extra: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Host {
    pub id: Id,
    pub at: Time,
    pub status: String,
    pub names: Vec<String>,
    pub addresses: Vec<(String, String)>,
    pub vendor: String,
    pub os: Vec<String>,
    pub ports: Vec<Port>,
}
impl Host {
    pub fn of(&self, t: &str) -> Vec<String> {
        self.addresses
            .iter()
            .filter(|(k, _)| k == t)
            .map(|(_, a)| a.clone())
            .collect()
    }
    pub fn ips(&self) -> Vec<String> {
        self.addresses
            .iter()
            .filter(|(k, _)| matches!(k.as_str(), "ipv4" | "ipv6"))
            .map(|(_, a)| a.clone())
            .collect()
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Source {
    pub id: Id,
    pub name: String,
    pub kind: String,
    pub sha256: String,
    pub domain: String,
    pub observed: Time,
    pub imported: Time,
    pub complete: bool,
    pub issues: Vec<String>,
    pub hosts: Vec<Host>,
    pub count: usize,
    pub version: String,
}
impl Source {
    pub fn new(project: Id, domain: &str, name: &str, kind: &str, data: &[u8]) -> Self {
        let digest = hash(data);
        Self {
            id: stable(project, &format!("source/{domain}/{kind}/{digest}")),
            name: name.into(),
            kind: kind.into(),
            sha256: digest,
            domain: domain.into(),
            imported: now(),
            complete: true,
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Evidence {
    pub source: Id,
    pub at: Time,
    pub imported: Time,
    pub domain: String,
    pub strength: Strength,
    pub value: String,
    pub actor: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Asset {
    pub id: Id,
    pub rev: u64,
    pub domain: String,
    pub lifecycle: String,
    pub data: Fields,
    pub design: Fields,
    pub observations: BTreeMap<String, Vec<Evidence>>,
    pub approved: BTreeSet<String>,
    pub author: String,
    pub updated: Time,
    pub attachments: Ids,
    pub links: Ids,
}
impl Asset {
    pub fn new(domain: &str, name: &str, role: &str) -> Self {
        Self {
            id: Id::new_v4(),
            domain: domain.into(),
            lifecycle: "current".into(),
            rev: 1,
            updated: now(),
            data: fields([("name", name), ("role", role)]),
            ..Self::default()
        }
    }
    pub fn value(&self, k: &str) -> &str {
        self.data
            .get(k)
            .map(String::as_str)
            .or_else(|| self.observed(k).map(|e| e.value.as_str()))
            .unwrap_or("")
    }
    pub fn name(&self) -> &str {
        self.value("name")
    }
    pub fn observed(&self, k: &str) -> Option<&Evidence> {
        self.observations
            .get(k)?
            .iter()
            .max_by_key(|e| (e.at, e.imported))
    }
    pub fn observe(&mut self, k: &str, e: Evidence) -> bool {
        let entries = self.observations.entry(k.to_owned()).or_default();
        if entries
            .iter()
            .any(|a| a.source == e.source && a.at == e.at && a.value == e.value)
        {
            return false;
        }
        entries.push(e);
        true
    }
    pub fn conflicts(&self) -> Vec<&str> {
        self.observations
            .iter()
            .filter_map(|(k, values)| {
                let last = self.observed(k)?;
                (self.data.get(k).is_some_and(|v| v != &last.value)
                    || values
                        .iter()
                        .any(|v| v.at == last.at && v.value != last.value))
                .then_some(k.as_str())
            })
            .collect()
    }
    pub fn all(&self) -> Fields {
        let mut out = self.data.clone();
        for k in self.observations.keys() {
            out.entry(k.clone()).or_insert_with(|| self.value(k).into());
        }
        out
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Record {
    pub id: Id,
    pub section: String,
    pub revision: u64,
    pub domain: String,
    pub asset: Option<Id>,
    pub refs: Ids,
    pub data: Fields,
    pub source: Option<Id>,
    pub at: Time,
    pub author: String,
    pub modified: Time,
    pub approved: bool,
}
impl Record {
    pub fn new(section: &str, domain: &str, data: Fields) -> Self {
        Self {
            id: Id::new_v4(),
            section: section.into(),
            revision: 1,
            domain: domain.into(),
            data,
            at: now(),
            modified: now(),
            ..Self::default()
        }
    }
    pub fn get(&self, k: &str) -> &str {
        field(&self.data, k)
    }
    pub fn name(&self) -> &str {
        [
            "name", "label", "device", "action", "id", "address", "rule", "subject", "from", "note",
        ]
        .into_iter()
        .map(|k| self.get(k))
        .find(|x| !x.is_empty())
        .unwrap_or(&self.section)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Attachment {
    pub id: Id,
    pub name: String,
    pub digest: String,
    pub content_type: String,
    pub description: String,
    pub restricted: bool,
    pub external: String,
    pub at: Time,
    pub author: String,
    pub bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Stamp {
    pub time: Time,
    pub author: String,
    pub operation: String,
    pub target: Id,
    pub previous_asset: Option<Asset>,
    pub previous_record: Option<Record>,
    pub revision: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Register {
    pub assets: IdMap<Asset>,
    pub records: IdMap<Record>,
    pub sources: IdMap<Source>,
    pub files: IdMap<Attachment>,
    pub org: Fields,
}
impl Register {
    pub fn endpoint<'a>(&'a self, value: &'a str) -> &'a str {
        if let Ok(id) = value.parse::<Id>() {
            if let Some(a) = self.asset(id)
                && !a.name().is_empty()
            {
                return a.name();
            }
            if let Some(r) = self.records.get(&id)
                && !r.get("name").is_empty()
            {
                return r.get("name");
            }
        }
        value
    }
    pub fn summary_names(&self, value: &str) -> String {
        if value.len() < 36 {
            return value.to_owned();
        }
        let mut out = String::new();
        for token in value.split_inclusive(char::is_whitespace) {
            let s = token.trim_end();
            out.push_str(self.endpoint(s));
            out.push_str(&token[s.len()..]);
        }
        out
    }
    pub fn rows<'a>(&'a self, section: &'a str) -> impl Iterator<Item = &'a Record> {
        self.records.values().filter(move |r| r.section == section)
    }
    pub fn attach_legacy(&mut self, source: Source) -> bool {
        if self.sources.contains_key(&source.id) {
            return false;
        }
        for (n, h) in source.hosts.iter().enumerate() {
            let mut a = Asset {
                id: h.id,
                rev: 1,
                domain: source.domain.clone(),
                updated: source.imported,
                lifecycle: "observed".into(),
                ..Asset::default()
            };
            let name = h
                .names
                .first()
                .cloned()
                .or_else(|| h.ips().first().cloned())
                .unwrap_or_else(|| format!("Host {}", n + 1));
            for (k, v) in [
                ("name", name),
                ("ip", h.ips().join("; ")),
                ("mac", h.of("mac").join("; ")),
                ("nic_vendor", h.vendor.clone()),
                ("os", h.os.join("; ")),
                ("host_status", h.status.clone()),
                ("names", h.names.join("; ")),
            ] {
                if !v.is_empty() {
                    a.observe(
                        k,
                        Evidence {
                            source: source.id,
                            at: h.at,
                            imported: source.imported,
                            domain: source.domain.clone(),
                            strength: Strength::Probable,
                            value: v,
                            actor: "XML".into(),
                        },
                    );
                }
            }
            self.assets.entry(h.id).or_insert(a);
        }
        self.sources.insert(source.id, source);
        true
    }
    pub fn asset(&self, id: Id) -> Option<&Asset> {
        self.assets.get(&id)
    }
}
