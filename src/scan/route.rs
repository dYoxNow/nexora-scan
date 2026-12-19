//! Analiza trasy do zakresu skanu przed skanem (B11).
//!
//! Program nie dodaje adresów ani tras (wymaga to administratora). Zamiast pustego wyniku
//! mówi, czy zakres jest w podsieci karty, za jej bramą, za inną kartą albo bez trasy.

use crate::domain::Adapter;
use ipnet::Ipv4Net;
use std::net::Ipv4Addr;

/// Najlepsza trasa systemu do adresu (wynik `GetBestRoute2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BestRoute {
    pub luid: u64,
    /// Następny skok; `None` dla adresu w podsieci interfejsu.
    pub next_hop: Option<Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteInfo {
    /// W podsieci karty: ARP, adresy MAC dostępne.
    OnLink,
    /// Przez bramę wybranej karty: ping i porty, bez MAC.
    ViaCardGateway(Ipv4Addr),
    /// System wyśle ruch inną kartą.
    ViaOtherInterface { luid: u64, name: String },
    /// Brak trasy z tej karty.
    NoRoute,
}

impl RouteInfo {
    fn rank(&self) -> u8 {
        match self {
            Self::OnLink => 0,
            Self::ViaCardGateway(_) => 1,
            Self::ViaOtherInterface { .. } => 2,
            Self::NoRoute => 3,
        }
    }

    pub fn scannable(&self) -> bool {
        matches!(self, Self::OnLink | Self::ViaCardGateway(_))
    }

    /// Opis pod polem zakresu.
    pub fn text(&self, range: &str) -> String {
        match self {
            Self::OnLink => format!("{range}: w podsieci karty, ARP i adresy MAC dostępne."),
            Self::ViaCardGateway(gw) => format!(
                "{range}: za bramą {gw}. Tylko ping i porty, bez MAC. Jeśli to sieć na tym samym kablu bez routera, brama jej nie zobaczy."
            ),
            Self::ViaOtherInterface { name, .. } => {
                format!("{range}: ruch do tego zakresu pójdzie kartą {name}.")
            }
            Self::NoRoute => format!(
                "Brak trasy do {range} z tej karty. Program nie zmienia adresów ani tras (wymaga to administratora). Aby zbadać tę sieć: ustaw na karcie adres z tej sieci w ustawieniach Windows, podłącz się do sieci z DHCP albo skanuj przez router lub VPN, który ją widzi. Zakres zostanie pominięty."
            ),
        }
    }
}

/// Klasyfikacja trasy względem wybranej karty.
pub fn classify(
    card: &Adapter,
    target: Ipv4Addr,
    best: Option<BestRoute>,
    cards: &[Adapter],
) -> RouteInfo {
    let on_link = super::plan::card_prefixes(card)
        .iter()
        .any(|n| n.contains(&target));
    let Some(best) = best else {
        return if on_link {
            RouteInfo::OnLink
        } else {
            RouteInfo::NoRoute
        };
    };
    if best.luid != card.luid {
        if on_link {
            return RouteInfo::OnLink;
        }
        let name = cards
            .iter()
            .find(|c| c.luid == best.luid)
            .map(|c| c.name.clone())
            .unwrap_or_else(|| format!("LUID {}", best.luid));
        return RouteInfo::ViaOtherInterface {
            luid: best.luid,
            name,
        };
    }
    match best.next_hop.filter(|h| !h.is_unspecified()) {
        None if on_link || card.point_to_point() => RouteInfo::OnLink,
        None => RouteInfo::NoRoute,
        Some(gw) => RouteInfo::ViaCardGateway(gw),
    }
}

/// Pierwszy i ostatni adres zakresu `a.b.c.d/n` albo `od-do`.
pub fn bounds(range: &str) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let r = range.trim();
    if let Some((a, b)) = r.split_once('-') {
        return Some((a.trim().parse().ok()?, b.trim().parse().ok()?));
    }
    if let Ok(net) = r.parse::<Ipv4Net>() {
        let (first, last) = if net.prefix_len() <= 30 {
            (
                Ipv4Addr::from(u32::from(net.network()) + 1),
                Ipv4Addr::from(u32::from(net.broadcast()) - 1),
            )
        } else {
            (net.network(), net.broadcast())
        };
        return Some((first, last));
    }
    let ip: Ipv4Addr = r.parse().ok()?;
    Some((ip, ip))
}

/// Stan trasy dla każdego zakresu IPv4: gorszy z wyników dla pierwszego i ostatniego adresu.
pub fn ranges(
    card: &Adapter,
    ranges: &[String],
    lookup: impl Fn(Ipv4Addr) -> Option<BestRoute>,
    cards: &[Adapter],
) -> Vec<(String, RouteInfo)> {
    ranges
        .iter()
        .filter(|r| !r.contains(':'))
        .filter_map(|r| {
            let (a, b) = bounds(r)?;
            let first = classify(card, a, lookup(a), cards);
            let last = classify(card, b, lookup(b), cards);
            Some((
                r.trim().to_owned(),
                if last.rank() > first.rank() {
                    last
                } else {
                    first
                },
            ))
        })
        .collect()
}

/// Zakresy do skanu i zakresy pominięte (nie do zbadania z tego miejsca).
pub fn split(statuses: &[(String, RouteInfo)], all: &[String]) -> (Vec<String>, Vec<String>) {
    let mut scan = Vec::new();
    let mut skipped = Vec::new();
    for r in all {
        let r = r.trim();
        match statuses.iter().find(|(s, _)| s == r) {
            Some((_, info)) if !info.scannable() => skipped.push(r.to_owned()),
            _ => scan.push(r.to_owned()),
        }
    }
    (scan, skipped)
}

/// Prefiks /24 dla wskazówki „Dodaj zakres”.
pub fn suggested_range(ip: Ipv4Addr) -> String {
    Ipv4Net::new(ip, 24)
        .map(|n| n.trunc().to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn card(luid: u64, ip: &str, name: &str) -> Adapter {
        Adapter {
            luid,
            name: name.into(),
            status: 1,
            ips: vec![ip.into()],
            gateways: vec!["10.19.25.1".into()],
            ..Default::default()
        }
    }

    #[test]
    fn four_route_classes_from_an_injected_table() {
        let eth = card(1, "10.19.25.10/24", "Ethernet");
        let wifi = card(2, "192.168.50.7/24", "Wi-Fi");
        let cards = [eth.clone(), wifi.clone()];
        let table = |t: Ipv4Addr| -> Option<BestRoute> {
            match t.octets() {
                [10, 19, 25, _] => Some(BestRoute {
                    luid: 1,
                    next_hop: None,
                }),
                [172, 16, ..] => Some(BestRoute {
                    luid: 1,
                    next_hop: Some(Ipv4Addr::new(10, 19, 25, 1)),
                }),
                [8, 8, ..] => Some(BestRoute {
                    luid: 2,
                    next_hop: Some(Ipv4Addr::new(192, 168, 50, 1)),
                }),
                _ => None,
            }
        };
        let got = ranges(
            &eth,
            &[
                "10.19.25.0/24".into(),
                "172.16.0.0/24".into(),
                "8.8.8.0/30".into(),
                "192.168.1.0/24".into(),
            ],
            table,
            &cards,
        );
        assert_eq!(got[0].1, RouteInfo::OnLink);
        assert_eq!(
            got[1].1,
            RouteInfo::ViaCardGateway(Ipv4Addr::new(10, 19, 25, 1))
        );
        assert_eq!(
            got[2].1,
            RouteInfo::ViaOtherInterface {
                luid: 2,
                name: "Wi-Fi".into()
            }
        );
        assert_eq!(got[3].1, RouteInfo::NoRoute);
        assert!(got[3].1.text("192.168.1.0/24").contains("administratora"));
        let all: Vec<String> = got.iter().map(|(r, _)| r.clone()).collect();
        let (scan, skipped) = split(&got, &all);
        assert_eq!(scan, ["10.19.25.0/24", "172.16.0.0/24"]);
        assert_eq!(skipped, ["8.8.8.0/30", "192.168.1.0/24"]);
    }

    #[test]
    fn range_bounds_and_suggestions() {
        assert_eq!(
            bounds("192.168.1.0/24"),
            Some((
                Ipv4Addr::new(192, 168, 1, 1),
                Ipv4Addr::new(192, 168, 1, 254)
            ))
        );
        assert_eq!(
            bounds("10.0.0.5-10.0.0.9"),
            Some((Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(10, 0, 0, 9)))
        );
        assert_eq!(
            bounds("10.0.0.5").map(|b| b.0),
            Some(Ipv4Addr::new(10, 0, 0, 5))
        );
        assert_eq!(bounds("bzdura"), None);
        assert_eq!(
            suggested_range(Ipv4Addr::new(192, 168, 1, 10)),
            "192.168.1.0/24"
        );
    }
}
