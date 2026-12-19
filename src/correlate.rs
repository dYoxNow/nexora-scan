use crate::{
    classify::{Review, index},
    model::*,
    scan::oui::mac,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use uuid::Uuid;

type Addresses = BTreeSet<[u8; 6]>;
type Ids = BTreeSet<Uuid>;
type Scope = (String, String);

#[derive(Default)]
struct Identity {
    scope: Scope,
    ips: BTreeSet<IpAddr>,
    macs: Addresses,
    /// Pary IP i MAC, także z adresami MAC administrowanymi lokalnie („losowymi”).
    /// Taki adres nie identyfikuje urządzenia sam, ale razem z tym samym IP tak.
    pairs: BTreeSet<(IpAddr, [u8; 6])>,
    traits: BTreeSet<(u8, String)>,
    warnings: BTreeSet<&'static str>,
    routed: bool,
    conflict: bool,
}

/// Segment dopasowania: przypisanie skanu do segmentu projektu (obserwacja źródła Windows)
/// ma pierwszeństwo przed segmentem z importu. Ręczne pole „Segment” w karcie hosta jest
/// tylko opisem i nie wpływa na dopasowanie.
fn segment_scope(e: &crate::classify::Evidence<'_>) -> String {
    e.observations
        .iter()
        .find(|o| o.key == ObservationKey::Segment && o.source == Source::Windows)
        .map(|o| o.value.trim())
        .unwrap_or_else(|| e.first(ObservationKey::Segment))
        .to_ascii_lowercase()
}

fn identities(scan: &Scan) -> BTreeMap<Uuid, Identity> {
    use ObservationKey::*;
    let mut by_mac: BTreeMap<_, BTreeSet<IpAddr>> = BTreeMap::new();
    let mut by_ip: BTreeMap<_, Addresses> = BTreeMap::new();
    let mut records = BTreeMap::new();
    for (id, e) in index(scan) {
        let mut item = Identity {
            scope: (segment_scope(&e), e.first(Vlan).into()),
            ips: e.values(Ip).filter_map(|s| s.parse().ok()).collect(),
            routed: !e.first(RoutedVia).is_empty(),
            ..Default::default()
        };
        if item.routed {
            item.warnings.insert("za bramą");
        }
        for address in e.values(Mac).filter_map(mac) {
            let shared =
                address.starts_with(&[0, 0, 94, 0, 1]) || address.starts_with(&[0, 0, 94, 0, 2]);
            if !item.routed && !shared {
                item.pairs.extend(item.ips.iter().map(|&ip| (ip, address)));
            }
            if address[0] & 2 != 0 {
                item.warnings.insert("losowy");
            } else if address.starts_with(&[0, 0, 94, 0, 1])
                || address.starts_with(&[0, 0, 94, 0, 2])
            {
                item.warnings.insert("wirtualny");
            } else if !item.routed {
                item.macs.insert(address);
                by_mac
                    .entry((item.scope.clone(), address))
                    .or_default()
                    .extend(&item.ips);
            }
            if !item.routed {
                for &ip in &item.ips {
                    by_ip
                        .entry((item.scope.clone(), ip))
                        .or_default()
                        .insert(address);
                }
            }
        }
        for (k, key) in [(0, Name), (1, Serial)] {
            item.traits
                .extend(e.values(key).map(|v| (k, v.to_lowercase())));
        }
        if e.services.is_empty()
            && e.observations.iter().any(|o| o.source == Source::Arp)
            && e.observations
                .iter()
                .all(|o| matches!(o.source, Source::Arp | Source::Oui))
        {
            item.warnings.insert("żywy (tylko L2)");
        }
        records.insert(id, item);
    }
    for i in records.values_mut() {
        if i.ips.iter().any(|ip| {
            by_ip
                .get(&(i.scope.clone(), *ip))
                .is_some_and(|ids| ids.len() > 1)
        }) {
            i.warnings.insert("konflikt IP");
            i.conflict = true;
        }
        if i.macs
            .iter()
            .any(|m| by_mac[&(i.scope.clone(), *m)].len() > 5)
        {
            i.warnings.insert("proxy ARP prawdopodobne");
            i.macs.clear();
            i.conflict = true;
        }
        if i.macs.len() > 1 {
            i.conflict = true;
        }
    }
    records
}

#[derive(Default)]
struct Lookup {
    by_mac: BTreeMap<(Scope, [u8; 6]), Ids>,
    by_ip: BTreeMap<(Scope, IpAddr), Ids>,
    by_pair: BTreeMap<(Scope, IpAddr, [u8; 6]), Ids>,
    macs: BTreeMap<Uuid, Addresses>,
}
impl Lookup {
    fn insert(&mut self, id: Uuid, i: &Identity) {
        for &ip in &i.ips {
            self.by_ip
                .entry((i.scope.clone(), ip))
                .or_default()
                .insert(id);
        }
        for &(ip, m) in &i.pairs {
            self.by_pair
                .entry((i.scope.clone(), ip, m))
                .or_default()
                .insert(id);
        }
        if i.macs.len() == 1 {
            for &m in &i.macs {
                self.by_mac
                    .entry((i.scope.clone(), m))
                    .or_default()
                    .insert(id);
                self.macs.entry(id).or_default().insert(m);
            }
        }
    }
    fn matching_mac(&self, i: &Identity) -> Option<Uuid> {
        if i.macs.len() != 1 {
            return None;
        }
        let mac = *i.macs.first()?;
        if let Some(ids) = self.by_mac.get(&(i.scope.clone(), mac)) {
            return (ids.len() == 1).then(|| *ids.first().unwrap());
        }
        // VLAN z tablicy FDB mówi tylko, gdzie widziano MAC. Gdy jedna strona
        // nie zna VLAN (np. host z IP przez VPN albo sąsiad LLDP), ten sam MAC
        // w tym samym segmencie to ten sam host, jeśli kandydat jest jeden.
        let (segment, vlan) = &i.scope;
        let ids = self
            .by_mac
            .iter()
            .filter(|(((s, v), m), _)| {
                *m == mac && s == segment && (v.is_empty() || vlan.is_empty())
            })
            .flat_map(|(_, ids)| ids.iter().copied())
            .collect::<Ids>();
        (ids.len() == 1).then(|| *ids.first().unwrap())
    }
    /// Jedyny wcześniejszy host z tą samą parą IP i MAC (także MAC lokalnym).
    fn matching_pair(&self, i: &Identity) -> Option<Uuid> {
        let ids = i
            .pairs
            .iter()
            .filter_map(|(ip, m)| self.by_pair.get(&(i.scope.clone(), *ip, *m)))
            .flatten()
            .copied()
            .collect::<Ids>();
        (ids.len() == 1).then(|| *ids.first().unwrap())
    }
    fn related(&self, i: &Identity) -> Ids {
        i.ips
            .iter()
            .filter_map(|ip| self.by_ip.get(&(i.scope.clone(), *ip)))
            .flatten()
            .copied()
            .collect()
    }
}

pub fn warnings(scan: &Scan) -> BTreeMap<Uuid, Vec<&'static str>> {
    identities(scan)
        .into_iter()
        .map(|(id, i)| (id, i.warnings.into_iter().collect()))
        .collect()
}

pub fn possible(old: &Scan, now: &Scan) -> BTreeMap<Uuid, Vec<Uuid>> {
    let mut lookup = Lookup::default();
    let history = identities(old);
    for (&id, i) in &history {
        lookup.insert(id, i)
    }
    identities(now)
        .into_iter()
        .filter(|(id, _)| !history.contains_key(id))
        .filter_map(|(id, i)| {
            let ids = lookup.related(&i);
            (!ids.is_empty()).then(|| (id, ids.into_iter().collect()))
        })
        .collect()
}

pub fn correlate(mut scan: Scan, history: &[Review], known: &[Host]) -> Review {
    let mut prior = BTreeMap::new();
    for r in history
        .iter()
        .rev()
        .filter(|r| r.scan.started <= scan.started)
    {
        for (id, i) in identities(&r.scan) {
            prior.entry(id).or_insert(i);
        }
    }
    let mut lookup = Lookup::default();
    for (&id, i) in &prior {
        lookup.insert(id, i);
    }
    let current = identities(&scan);
    let mut local = Lookup::default();
    let mut remap = BTreeMap::new();
    let mut order = current.iter().collect::<Vec<_>>();
    order.sort_by_key(|(_, i)| i.macs.is_empty());
    let mut claims = BTreeMap::<Uuid, Vec<Uuid>>::new();
    for (id, i) in &order {
        if i.conflict
            || i.traits.is_empty()
            || lookup.matching_mac(i).is_some()
            || lookup.matching_pair(i).is_some()
        {
            continue;
        }
        let matches = lookup
            .related(i)
            .into_iter()
            .filter(|old| {
                let p = &prior[old];
                !p.conflict
                    && (p.macs.is_empty() || i.macs.is_empty() || p.macs == i.macs)
                    && !p.traits.is_disjoint(&i.traits)
            })
            .collect::<Vec<_>>();
        if matches.len() == 1 {
            claims.entry(matches[0]).or_default().push(**id);
        }
    }
    let unique = claims
        .into_iter()
        .filter(|(_, ids)| ids.len() == 1)
        .map(|(old, ids)| (ids[0], old))
        .collect::<BTreeMap<_, _>>();
    for (&id, i) in order {
        let candidate = local
            .matching_mac(i)
            .or_else(|| lookup.matching_mac(i))
            .or_else(|| (!i.conflict).then(|| lookup.matching_pair(i)).flatten())
            .or_else(|| unique.get(&id).copied())
            .unwrap_or(id);
        let chosen = if local
            .macs
            .get(&candidate)
            .is_some_and(|m| !m.is_empty() && !i.macs.is_empty() && m != &i.macs)
        {
            id
        } else {
            candidate
        };
        local.insert(chosen, i);
        remap.insert(id, chosen);
    }
    for o in &mut scan.observations {
        o.host_id = remap[&o.host_id]
    }
    for s in &mut scan.services {
        s.host_id = remap[&s.host_id]
    }
    for l in &mut scan.links {
        l.a_host = remap[&l.a_host];
        l.b_host = remap[&l.b_host];
    }
    scan.links.retain(|l| l.a_host != l.b_host);
    Review::new(scan, known)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ObservationKey::*;
    const A: &str = "00:11:22:33:44:55";
    const B: &str = "00:11:22:33:44:56";
    fn add(s: &mut Scan, ip: u8, m: &str, name: &str, segment: &str, routed: &str) -> Uuid {
        let id = Uuid::new_v4();
        for (key, value) in [
            (Ip, format!("192.0.2.{ip}")),
            (Mac, m.into()),
            (Name, name.into()),
            (Segment, segment.into()),
            (RoutedVia, routed.into()),
        ] {
            if !value.is_empty() {
                s.observations.push(Observation {
                    host_id: id,
                    source: Source::Arp,
                    key,
                    value,
                    at: 1,
                })
            }
        }
        id
    }
    fn empty() -> Scan {
        Scan::new(1, ScanStatus::Import)
    }
    #[test]
    fn same_ip_and_local_mac_is_the_same_host_across_reviews() {
        // Regresja: host z MAC administrowanym lokalnie (np. 16:FE:BF:…) i tym samym IP
        // był w przeglądzie jednocześnie „Nowy” i „Zniknął”.
        const LOCAL: &str = "16:FE:BF:DA:98:3B";
        let mut old = empty();
        let a = add(&mut old, 31, LOCAL, "", "", "");
        let history = [Review::new(old, &[])];
        let mut s = empty();
        let b = add(&mut s, 31, LOCAL, "", "", "");
        let now = correlate(s, &history, &[]);
        assert_eq!(now.hosts.len(), 1);
        assert_eq!(now.hosts[0].id, a);
        assert!(now.scan.observations.iter().all(|o| o.host_id != b));
        // Ten sam lokalny MAC pod innym IP nie wystarcza do połączenia.
        let mut s = empty();
        let c = add(&mut s, 32, LOCAL, "", "", "");
        let now = correlate(s, &history, &[]);
        assert_eq!(now.hosts[0].id, c);
    }
    #[test]
    fn mac_keeps_dhcp_and_manual_fields_and_replacement_is_separate() {
        let mut old = empty();
        let a = add(&mut old, 1, A, "unit", "", "");
        let mut record = Host::new(a, 1);
        record.role = "Operator".into();
        let history = [Review::new(old, std::slice::from_ref(&record))];
        let mut s = empty();
        add(&mut s, 3, A, "unit", "", "");
        let b = add(&mut s, 1, B, "unit", "", "");
        let now = correlate(s, &history, &[record]);
        assert_eq!(now.hosts.len(), 2);
        assert!(now.hosts.iter().any(|h| h.id == a && h.role == "Operator"));
        assert_eq!(possible(&history[0].scan, &now.scan)[&b], [a]);
    }
    #[test]
    fn scope_conflicts_and_proxy() {
        let mut s = empty();
        add(&mut s, 1, A, "", "a", "");
        add(&mut s, 2, A, "", "a", "");
        add(&mut s, 2, A, "", "b", "");
        let x = add(&mut s, 2, B, "", "b", "");
        let now = correlate(s, &[], &[]);
        assert_eq!(now.hosts.len(), 3);
        assert!(warnings(&now.scan)[&x].contains(&"konflikt IP"));
        let mut proxy = empty();
        for i in 1..=6 {
            add(&mut proxy, i, A, "", "", "");
        }
        let now = correlate(proxy, &[], &[]);
        assert_eq!(now.hosts.len(), 6);
        assert!(
            warnings(&now.scan)
                .values()
                .all(|v| v.contains(&"proxy ARP prawdopodobne"))
        );
    }
    #[test]
    fn weak_evidence_never_collapses() {
        // Wirtualny MAC VRRP jest współdzielony przez routery, a samo IP to za mało.
        // Lokalny MAC z tym samym IP łączy test same_ip_and_local_mac_is_the_same_host….
        for m in ["00:00:5E:00:01:07", ""] {
            let mut s = empty();
            let a = add(&mut s, 1, m, "", "", "");
            let mut next = empty();
            add(&mut next, 1, m, "", "", "");
            let new = correlate(next, &[Review::new(s, &[])], &[]);
            assert_ne!(a, new.hosts[0].id);
        }
        let mut s = empty();
        let a = add(&mut s, 1, A, "unit", "", "gateway");
        add(&mut s, 2, A, "unit", "", "gateway");
        let old = correlate(s, &[], &[]);
        assert_eq!(old.hosts.len(), 2);
        let mut next = empty();
        add(&mut next, 1, B, "UNIT", "", "gateway");
        let new = correlate(next, &[old], &[]);
        assert_eq!(a, new.hosts[0].id);
    }
}
