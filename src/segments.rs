//! Segmenty sieci projektu: odseparowane sieci (fizycznie, VLAN, routowane, VPN, offline).
//!
//! Każdy skan należy do segmentu. Hosty dopasowuje się w obrębie segmentu, więc ta sama
//! adresacja w dwóch sieciach nie tworzy konfliktów. Zapis w `meta["segments"]`
//! (`{"v":1,"items":[…]}`), przypisanie skanu w `meta["scan.<id>.segment"]`.

use crate::domain::Adapter;
use crate::model::{Observation, ObservationKey, Scan, Source};
use crate::scan::plan::{remote_prefix, source_prefix};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

/// Segment „Sieć główna”: projekty 3.0 i skany bez przypisania. Hosty tego segmentu nie
/// dostają obserwacji segmentu, więc dopasowanie działa jak w 3.0.
pub const MAIN: Uuid = Uuid::from_u128(0x6e65_786f_7261_2d6d_6169_6e2d_7365_6730);
pub const MAIN_NAME: &str = "Sieć główna";
pub const META: &str = "segments";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SegmentKind {
    #[default]
    Lan,
    Vlan,
    Routed,
    Vpn,
    Offline,
}

impl SegmentKind {
    pub const ALL: [Self; 5] = [
        Self::Lan,
        Self::Vlan,
        Self::Routed,
        Self::Vpn,
        Self::Offline,
    ];
    pub fn label_pl(self) -> &'static str {
        match self {
            Self::Lan => "LAN",
            Self::Vlan => "VLAN",
            Self::Routed => "Routowany",
            Self::Vpn => "VPN",
            Self::Offline => "Offline",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub kind: SegmentKind,
    #[serde(default)]
    pub vlan: Option<u16>,
    #[serde(default)]
    pub ranges: Vec<String>,
    #[serde(default)]
    pub gateway_mac: Option<String>,
    #[serde(default)]
    pub note: String,
    /// Oczekiwany serwer DHCP (B9). Inny serwer w skanie daje ustalenie.
    #[serde(default)]
    pub expected_dhcp: Option<String>,
}

impl Segment {
    pub fn new(name: impl Into<String>, kind: SegmentKind) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            kind,
            vlan: None,
            ranges: Vec::new(),
            gateway_mac: None,
            note: String::new(),
            expected_dhcp: None,
        }
    }

    pub fn main() -> Self {
        Self {
            id: MAIN,
            ..Self::new(MAIN_NAME, SegmentKind::Lan)
        }
    }

    pub fn validate(&self) -> Result<()> {
        let n = self.name.trim();
        ensure!(
            !n.is_empty() && n.chars().count() <= 60,
            "Nazwa segmentu musi mieć od 1 do 60 znaków."
        );
        ensure!(
            self.vlan.is_none_or(|v| (1..=4094).contains(&v)),
            "VLAN musi mieć numer od 1 do 4094."
        );
        Ok(())
    }

    /// Klucz zakresu dopasowania: pusty dla sieci głównej (jak w 3.0).
    pub fn scope(id: Uuid) -> String {
        if id == MAIN {
            String::new()
        } else {
            id.to_string()
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Stored {
    v: u32,
    items: Vec<Segment>,
}

/// Odczyt listy segmentów. Brak wpisu (projekt 3.0) albo uszkodzony wpis daje pustą listę;
/// segment główny dokłada [`Segments::ensure_main`].
pub fn parse(json: Option<&str>) -> Vec<Segment> {
    json.and_then(|j| serde_json::from_str::<Stored>(j).ok())
        .filter(|s| s.v == 1)
        .map(|s| s.items)
        .unwrap_or_default()
}

pub fn to_json(items: &[Segment]) -> String {
    serde_json::to_string(&Stored {
        v: 1,
        items: items.to_vec(),
    })
    .unwrap_or_default()
}

pub fn scan_key(scan: Uuid) -> String {
    format!("scan.{scan}.segment")
}

/// Segment skanu z meta: brak wpisu oznacza sieć główną.
pub fn of_scan(value: Option<&str>) -> Uuid {
    value
        .and_then(|v| Uuid::parse_str(v.trim()).ok())
        .unwrap_or(MAIN)
}

/// Zapewnia segment główny, gdy któryś skan do niego należy. Uzupełnia zakresy segmentu
/// głównego z zakresów jego skanów, aby propozycja segmentu rozpoznała tę samą sieć.
pub fn ensure_main(items: &mut Vec<Segment>, scans: &[(&Scan, Uuid)]) {
    let main_scans: Vec<&Scan> = scans
        .iter()
        .filter(|(_, s)| *s == MAIN)
        .map(|(s, _)| *s)
        .collect();
    if main_scans.is_empty() {
        return;
    }
    if !items.iter().any(|s| s.id == MAIN) {
        items.insert(0, Segment::main());
    }
    let main = items.iter_mut().find(|s| s.id == MAIN).expect("main");
    if main.ranges.is_empty() {
        for scan in main_scans {
            for r in &scan.ranges {
                if !main.ranges.contains(r) {
                    main.ranges.push(r.clone());
                }
            }
        }
    }
}

/// Dodaje każdemu hostowi skanu obserwację segmentu (źródło Windows). Sieć główna
/// nie dostaje obserwacji, aby projekty 3.0 dopasowywały się bez zmian.
pub fn tag(scan: &mut Scan, segment: Uuid) {
    if segment == MAIN {
        return;
    }
    let value = segment.to_string();
    let mut hosts: Vec<Uuid> = scan
        .observations
        .iter()
        .map(|o| o.host_id)
        .chain(scan.services.iter().map(|s| s.host_id))
        .collect();
    hosts.sort_unstable();
    hosts.dedup();
    scan.observations.retain(|o| {
        !(o.key == ObservationKey::Segment && o.source == Source::Windows && o.value != value)
    });
    for host_id in hosts {
        let tagged = scan.observations.iter().any(|o| {
            o.host_id == host_id
                && o.key == ObservationKey::Segment
                && o.source == Source::Windows
                && o.value == value
        });
        if !tagged {
            scan.observations.push(Observation {
                host_id,
                source: Source::Windows,
                key: ObservationKey::Segment,
                value: value.clone(),
                at: scan.started,
            });
        }
    }
}

/// Segment hosta według obserwacji (źródło Windows); bez niej sieć główna.
pub fn of_host(scan: &Scan, host: Uuid) -> Uuid {
    scan.observations
        .iter()
        .find(|o| {
            o.host_id == host && o.key == ObservationKey::Segment && o.source == Source::Windows
        })
        .and_then(|o| Uuid::parse_str(&o.value).ok())
        .unwrap_or(MAIN)
}

pub fn name_of(items: &[Segment], id: Uuid) -> String {
    items
        .iter()
        .find(|s| s.id == id)
        .map(|s| s.name.clone())
        .unwrap_or_else(|| {
            if id == MAIN {
                MAIN_NAME.into()
            } else {
                "Segment usunięty".into()
            }
        })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Proposal {
    /// Istniejący segment, opcjonalnie z ostrzeżeniem.
    Existing { id: Uuid, warning: Option<String> },
    /// Nowy segment do utworzenia przy starcie skanu.
    New(Segment),
}

impl Proposal {
    pub fn id(&self) -> Uuid {
        match self {
            Self::Existing { id, .. } => *id,
            Self::New(s) => s.id,
        }
    }
}

/// Propozycja segmentu przed skanem:
/// 1. karta punkt‑punkt lub VPN → segment VPN tej karty (istniejący o tej nazwie albo nowy);
/// 2. istniejący segment o tym samym MAC bramy;
/// 3. istniejący segment z tym samym prefiksem karty (z ostrzeżeniem);
/// 4. nowy segment LAN „Sieć <prefiks>”.
pub fn propose(card: &Adapter, gateway_mac: Option<&str>, existing: &[Segment]) -> Proposal {
    if card.point_to_point() || card.kind == "VPN" {
        let name = format!("VPN {}", card.name.trim());
        if let Some(s) = existing
            .iter()
            .find(|s| s.kind == SegmentKind::Vpn && s.name == name)
        {
            return Proposal::Existing {
                id: s.id,
                warning: None,
            };
        }
        let mut s = Segment::new(name, SegmentKind::Vpn);
        s.ranges = remote_prefix(card)
            .map(|p| p.trunc().to_string())
            .into_iter()
            .collect();
        return Proposal::New(s);
    }
    let gateway_mac = gateway_mac.and_then(crate::scan::oui::mac);
    if let Some(mac) = gateway_mac
        && let Some(s) = existing.iter().find(|s| {
            s.gateway_mac
                .as_deref()
                .and_then(crate::scan::oui::mac)
                .is_some_and(|m| m == mac)
        })
    {
        return Proposal::Existing {
            id: s.id,
            warning: None,
        };
    }
    let prefix = source_prefix(card).map(|p| p.trunc());
    if let Some(prefix) = prefix {
        let text = prefix.to_string();
        if let Some(s) = existing.iter().find(|s| {
            s.ranges.iter().any(|r| {
                r == &text
                    || r.parse::<ipnet::Ipv4Net>()
                        .is_ok_and(|n| n.trunc() == prefix || n.contains(&prefix.addr()))
            })
        }) {
            let differs = gateway_mac.is_some() && s.gateway_mac.is_some();
            return Proposal::Existing {
                id: s.id,
                warning: Some(format!(
                    "Ta sama adresacja co „{}”.{} Jeśli to inna sieć, utwórz nowy segment.",
                    s.name,
                    if differs { " Inna brama (MAC)." } else { "" }
                )),
            };
        }
    }
    let name = prefix
        .map(|p| format!("Sieć {p}"))
        .unwrap_or_else(|| format!("Sieć {}", card.name.trim()));
    let mut s = Segment::new(name, SegmentKind::Lan);
    s.ranges = prefix.map(|p| p.to_string()).into_iter().collect();
    s.gateway_mac = gateway_mac.map(crate::scan::oui::format_mac);
    Proposal::New(s)
}

/// Liczba hostów w segmentach dla podglądu.
pub fn host_counts(scan: &Scan) -> BTreeMap<Uuid, usize> {
    let mut seen: BTreeMap<Uuid, Uuid> = BTreeMap::new();
    for o in &scan.observations {
        seen.entry(o.host_id).or_insert(MAIN);
        if o.key == ObservationKey::Segment
            && o.source == Source::Windows
            && let Ok(id) = Uuid::parse_str(&o.value)
        {
            seen.insert(o.host_id, id);
        }
    }
    let mut out = BTreeMap::new();
    for segment in seen.values() {
        *out.entry(*segment).or_default() += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ScanStatus;

    fn card(ip: &str, kind: &str) -> Adapter {
        Adapter {
            name: "Ethernet".into(),
            kind: kind.into(),
            ips: vec![ip.into()],
            gateways: vec!["10.0.0.1".into()],
            status: 1,
            luid: 1,
            guid: "G".into(),
            addresses_ok: true,
            ..Default::default()
        }
    }

    #[test]
    fn propose_covers_four_cases() {
        // 1. VPN
        let mut vpn = card("172.16.5.2/32", "VPN");
        vpn.name = "WireGuard".into();
        vpn.gateways.clear();
        let Proposal::New(s) = propose(&vpn, None, &[]) else {
            panic!("vpn")
        };
        assert_eq!(
            (s.kind, s.name.as_str()),
            (SegmentKind::Vpn, "VPN WireGuard")
        );
        let again = propose(&vpn, None, std::slice::from_ref(&s));
        assert_eq!(again.id(), s.id);
        // 2. ten sam MAC bramy
        let mut a = Segment::new("Hala A", SegmentKind::Lan);
        a.gateway_mac = Some("00:11:22:33:44:55".into());
        a.ranges = vec!["192.168.50.0/24".into()];
        let lan = card("10.0.0.5/24", "Ethernet");
        let p = propose(&lan, Some("00-11-22-33-44-55"), std::slice::from_ref(&a));
        assert_eq!(
            p,
            Proposal::Existing {
                id: a.id,
                warning: None
            }
        );
        // 3. ten sam prefiks, z ostrzeżeniem
        let mut b = Segment::new("Biuro", SegmentKind::Lan);
        b.ranges = vec!["10.0.0.0/24".into()];
        let Proposal::Existing { id, warning } = propose(&lan, None, &[a.clone(), b.clone()])
        else {
            panic!("prefix")
        };
        assert_eq!(id, b.id);
        assert!(warning.unwrap().contains("Biuro"));
        // 4. nowy segment
        let Proposal::New(n) = propose(
            &card("10.9.0.5/16", "Ethernet"),
            Some("aa:bb:cc:00:00:01"),
            &[a, b],
        ) else {
            panic!("new")
        };
        assert_eq!(n.name, "Sieć 10.9.0.0/16");
        assert_eq!(n.gateway_mac.as_deref(), Some("AA:BB:CC:00:00:01"));
    }

    #[test]
    fn storage_round_trip_and_main_segment() {
        assert!(parse(None).is_empty());
        assert!(parse(Some("{\"v\":2,\"items\":[]}")).is_empty());
        let mut s = Segment::new("Szafa R2", SegmentKind::Vlan);
        s.vlan = Some(20);
        let json = to_json(std::slice::from_ref(&s));
        assert_eq!(parse(Some(&json)), vec![s.clone()]);
        assert!(s.validate().is_ok());
        s.vlan = Some(5000);
        assert!(s.validate().is_err());
        assert_eq!(of_scan(None), MAIN);
        let mut scan = Scan::new(1, ScanStatus::Complete);
        scan.ranges = vec!["10.0.0.0/24".into()];
        let mut items = vec![];
        ensure_main(&mut items, &[(&scan, MAIN)]);
        assert_eq!(items[0].id, MAIN);
        assert_eq!(items[0].ranges, ["10.0.0.0/24"]);
        assert_eq!(Segment::scope(MAIN), "");
    }

    #[test]
    fn tagging_is_idempotent_and_skips_main() {
        let mut scan = Scan::new(1, ScanStatus::Complete);
        let h = Uuid::new_v4();
        scan.observations.push(Observation {
            host_id: h,
            source: Source::Arp,
            key: ObservationKey::Ip,
            value: "10.0.0.2".into(),
            at: 1,
        });
        let before = scan.clone();
        tag(&mut scan, MAIN);
        assert_eq!(scan, before);
        let seg = Uuid::new_v4();
        tag(&mut scan, seg);
        tag(&mut scan, seg);
        assert_eq!(scan.observations.len(), 2);
        assert_eq!(of_host(&scan, h), seg);
        assert_eq!(host_counts(&scan)[&seg], 1);
    }
}
