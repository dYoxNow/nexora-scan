//! Sąsiedzi IPv6 w podsieci karty bez uprawnień administratora (B8): jedno zapytanie
//! mDNS (ff02::fb) i jedno LLMNR (ff02::1:3) zwykłym gniazdem wysyłającym, krótkie
//! oczekiwanie, potem odczyt tablicy sąsiadów systemu. Tylko dla karty LAN, nie VPN.
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use super::api::NetApi;
use super::probes::dns;
use super::probes::udp::mdns_query;
use super::rate::SafetyLimits;
use crate::domain::Adapter;

pub const MAX: usize = 256;
const WINDOW: Duration = Duration::from_millis(700);
const MDNS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
const LLMNR: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 3);

fn own_v6(card: &Adapter) -> Vec<Ipv6Addr> {
    card.ips
        .iter()
        .filter_map(|s| s.split(['/', '%']).next()?.parse::<Ipv6Addr>().ok())
        .collect()
}

/// Karta LAN z adresem IPv6; połączenia VPN i punkt-punkt są pomijane.
pub fn eligible(card: &Adapter) -> bool {
    card.kind != "VPN" && !card.point_to_point() && card.v6_index != 0 && !own_v6(card).is_empty()
}

/// Adresy sąsiadów IPv6 wybranej karty (do `MAX`), posortowane.
pub fn discover(
    api: &dyn NetApi,
    limits: &SafetyLimits,
    card: &Adapter,
    cancelled: &dyn Fn() -> bool,
) -> Vec<Ipv6Addr> {
    if !eligible(card) {
        return Vec::new();
    }
    let Some(slot) = limits.try_acquire(uuid::Uuid::new_v5(
        &uuid::Uuid::NAMESPACE_OID,
        b"ipv6-multicast",
    )) else {
        return Vec::new();
    };
    let groups = [
        (MDNS, 5353, mdns_query()),
        (LLMNR, 5355, dns::query(0x4e58, 0, "nexora", 1, 1)),
    ];
    for (group, port, payload) in groups {
        if cancelled() || !slot.wait(&[Duration::ZERO]) {
            break;
        }
        let to = SocketAddr::new(IpAddr::V6(group), port);
        let _ = api.udp_discover6(card.v6_index, to, &payload, WINDOW, cancelled);
    }
    let own = own_v6(card);
    let mut found: Vec<Ipv6Addr> = api
        .ipv6_neighbors(card.luid)
        .into_iter()
        .filter(|a| {
            !a.is_multicast()
                && !a.is_unspecified()
                && !a.is_loopback()
                && a.to_ipv4_mapped().is_none()
                && !own.contains(a)
        })
        .collect();
    found.sort();
    found.dedup();
    found.truncate(MAX);
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::fake::{FakeNet, Kind};
    use crate::scan::plan::Profile;
    use std::sync::{Arc, atomic::AtomicBool};

    fn card(kind: &str, ips: &[&str]) -> Adapter {
        Adapter {
            guid: "{g}".into(),
            luid: 7,
            index: 3,
            v6_index: 3,
            kind: kind.into(),
            ips: ips.iter().map(|s| (*s).into()).collect(),
            ..Default::default()
        }
    }

    fn limits() -> SafetyLimits {
        SafetyLimits::new(Profile::OtSafe, Arc::new(AtomicBool::new(false)))
    }

    #[test]
    fn lan_card_sends_two_multicasts_and_reads_neighbors() {
        let mut net = FakeNet::default();
        let a: Ipv6Addr = "fe80::2".parse().unwrap();
        let own: Ipv6Addr = "fe80::1".parse().unwrap();
        net.neighbors6 = vec![a, own, a, "ff02::1".parse().unwrap()];
        let found = discover(
            &net,
            &limits(),
            &card("Ethernet", &["192.0.2.5/24", "fe80::1%3/64"]),
            &|| false,
        );
        assert_eq!(found, vec![a]);
        let sent: Vec<_> = net
            .packets()
            .into_iter()
            .filter(|p| p.kind == Kind::Multicast)
            .map(|p| p.port)
            .collect();
        assert_eq!(sent, vec![5353, 5355]);
    }

    #[test]
    fn vpn_and_ipv4_only_cards_send_nothing() {
        let mut net = FakeNet::default();
        net.neighbors6 = vec!["fe80::2".parse().unwrap()];
        for c in [
            card("VPN", &["10.0.0.2/24", "fe80::1%3/64"]),
            card("Ethernet", &["192.0.2.5/24"]),
        ] {
            assert!(discover(&net, &limits(), &c, &|| false).is_empty());
        }
        assert!(net.packets().is_empty());
    }
}
