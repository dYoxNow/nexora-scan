use crate::{
    classify::{Evidence, Review, index},
    correlate::possible,
    model::*,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};
use uuid::Uuid;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Changes {
    pub added: BTreeSet<Uuid>,
    pub missing: BTreeSet<Uuid>,
    pub unchecked: BTreeSet<Uuid>,
    pub changed: BTreeMap<Uuid, Vec<Delta>>,
    pub possible: BTreeMap<Uuid, Vec<Uuid>>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Delta {
    pub field: String,
    pub before: String,
    pub after: String,
}

impl Changes {
    pub fn status(&self, id: Uuid) -> &'static str {
        if self.added.contains(&id) {
            "Nowy"
        } else if self.missing.contains(&id) {
            "Zniknął"
        } else if self.unchecked.contains(&id) {
            "Nie sprawdzono"
        } else if self.changed.contains_key(&id) {
            "Zmieniony"
        } else {
            ""
        }
    }
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.missing.is_empty()
            && self.unchecked.is_empty()
            && self.changed.is_empty()
    }
}

pub fn covers(s: &Scan, address: &str) -> bool {
    if s.status != ScanStatus::Complete {
        return false;
    }
    covers_ranges(&s.ranges, &s.local_ip, address)
}

/// Czy adres leży w zbadanych zakresach segmentu hosta. Przegląd złożony z wizyty
/// (z mapą `coverage`) liczy tylko zakończone skany segmentu, w którym był host; segment
/// niezbadany w tym przeglądzie daje „Nie sprawdzono”, nigdy „Zniknął”.
pub fn covers_host(prev: &Scan, curr: &Scan, host: Uuid, address: &str) -> bool {
    if curr.coverage.is_empty() {
        return covers(curr, address);
    }
    let segment = crate::segments::Segment::scope(crate::segments::of_host(prev, host));
    curr.coverage
        .get(&segment)
        .is_some_and(|ranges| covers_ranges(ranges, &curr.local_ip, address))
}

pub fn covers_ranges(ranges: &[String], local_ip: &str, address: &str) -> bool {
    let Ok(ip) = address.trim().parse::<IpAddr>() else {
        return false;
    };
    if ip.is_multicast() || ip.is_unspecified() || local_ip.parse::<IpAddr>().ok() == Some(ip) {
        return false;
    }
    ranges
        .iter()
        .flat_map(|r| r.split([',', ';']))
        .any(|range| {
            let r = range.trim();
            if let Ok(net) = r.parse::<ipnet::IpNet>() {
                if let ipnet::IpNet::V4(v) = net
                    && v.prefix_len() < 31
                    && (ip == v.network() || ip == v.broadcast())
                {
                    return false;
                }
                return net.contains(&ip);
            }
            if let Some((a, b)) = r.split_once('-') {
                let (Ok(a), Ok(b)) = (a.trim().parse::<IpAddr>(), b.trim().parse::<IpAddr>())
                else {
                    return false;
                };
                return a.is_ipv4() == b.is_ipv4() && a <= ip && ip <= b;
            }
            r.parse::<IpAddr>().ok() == Some(ip)
        })
}

pub fn values(e: &Evidence<'_>, k: ObservationKey) -> String {
    e.values(k)
        .map(|v| match k {
            ObservationKey::Mac => crate::scan::oui::mac(v)
                .map(crate::scan::oui::format_mac)
                .unwrap_or_else(|| v.into()),
            ObservationKey::Ip => v
                .parse::<IpAddr>()
                .map(|ip| ip.to_string())
                .unwrap_or_else(|_| v.into()),
            _ => v.into(),
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ")
}

fn ports<'a>(e: &Evidence<'a>) -> BTreeMap<(String, u16), &'a Service> {
    let mut list = BTreeMap::new();
    for &s in &e.services {
        let k = (s.proto.to_lowercase(), s.port);
        if list.get(&k).is_none_or(|old: &&Service| s.at >= old.at) {
            list.insert(k, s);
        }
    }
    list
}

fn compare(a: &Evidence<'_>, b: &Evidence<'_>, probed: &BTreeMap<String, bool>) -> Vec<Delta> {
    use ObservationKey::*;
    let mut changes = Vec::new();
    for (field, key) in [
        ("IP", Ip),
        ("MAC", Mac),
        ("Nazwa", Name),
        ("Model", Model),
        ("Firmware", Firmware),
    ] {
        let before = values(a, key);
        let after = values(b, key);
        if before != after && !after.is_empty() {
            changes.push(Delta {
                field: field.into(),
                before,
                after,
            });
        }
    }
    let old = ports(a);
    for ((proto, port), new) in ports(b) {
        let prior = old.get(&(proto.clone(), port));
        if let Some(s) = prior {
            let response_only =
                proto == "udp" && (s.name.is_empty() || new.name.is_empty() || s.name == new.name);
            if !new.state.changed_from(s.state, response_only)
                && !(new.state == PortState::Open
                    && s.state == PortState::Open
                    && !new.name.is_empty()
                    && s.name != new.name)
            {
                continue;
            }
        } else if new.state != PortState::Open {
            continue;
        }
        let show = |s: &Service| {
            format!("{} {}", s.state.label_pl(), s.name)
                .trim()
                .to_owned()
        };
        changes.push(Delta {
            field: format!("{proto}/{port}"),
            before: prior.map_or_else(|| "brak danych".into(), |s| show(s)),
            after: show(new),
        });
    }
    let current = ports(b);
    for ((proto, port), s) in old {
        let key = format!("{proto}/{port}");
        if s.state == PortState::Open
            && probed.get(&key) == Some(&true)
            && !current.contains_key(&(proto.clone(), port))
        {
            changes.push(Delta {
                field: key,
                before: format!("{} {}", s.state.label_pl(), s.name)
                    .trim()
                    .to_owned(),
                after: "brak odpowiedzi".into(),
            });
        }
    }
    changes
}

pub fn diff(prev: &Review, curr: &Review) -> Changes {
    let mut out = Changes {
        possible: possible(&prev.scan, &curr.scan),
        ..Default::default()
    };
    let a = index(&prev.scan);
    let b = index(&curr.scan);
    let probed = if curr.scan.status == ScanStatus::Complete && curr.scan.imports.is_empty() {
        curr.scan.flags.clone()
    } else {
        BTreeMap::new()
    };
    for (&id, old) in &a {
        if let Some(new) = b.get(&id) {
            let rows = compare(old, new, &probed);
            if !rows.is_empty() {
                out.changed.insert(id, rows);
            }
        } else if old
            .values(ObservationKey::Ip)
            .any(|s| covers_host(&prev.scan, &curr.scan, id, s))
        {
            out.missing.insert(id);
        } else {
            out.unchecked.insert(id);
        }
    }
    out.added.extend(b.keys().filter(|k| !a.contains_key(k)));
    out
}

#[derive(Debug, PartialEq, Eq)]
pub struct TimelineEntry {
    pub at: i64,
    pub events: Vec<String>,
    pub unchanged: usize,
}

pub(crate) fn describe(delta: &Delta) -> String {
    let field = &delta.field;
    if field.contains('/') {
        let open = |s: &str| {
            s.split_whitespace().next() == Some(PortState::Open.label_pl())
                && !s.starts_with("otwarty lub")
        };
        if open(&delta.after) && !open(&delta.before) {
            return format!("Nowy otwarty port {field}");
        }
        if delta.after.split_whitespace().next() == Some(PortState::Closed.label_pl()) {
            return format!("Port zamknięty {field}");
        }
    }
    let label = match field.as_str() {
        "Firmware" => "firmware",
        "Nazwa" => "nazwy",
        "Model" => "modelu",
        other => other,
    };
    let before = if delta.before.is_empty() {
        "brak danych"
    } else {
        &delta.before
    };
    format!("Zmiana {label}: {before} → {}", delta.after)
}

pub fn timeline(reviews: &[Review], id: Uuid) -> Vec<TimelineEntry> {
    timeline_cached(reviews, &[], id)
}

/// Kolejne porównania są już dostępne w widoku projektu. Po przerwie
/// porównujemy host z ostatnim przeglądem, w którym faktycznie wystąpił.
pub(crate) fn timeline_cached(
    reviews: &[Review],
    history: &[Changes],
    id: Uuid,
) -> Vec<TimelineEntry> {
    let mut out: Vec<TimelineEntry> = Vec::new();
    let mut last: Option<usize> = None;
    for (i, r) in reviews.iter().enumerate() {
        let present = r.hosts.iter().any(|h| h.id == id);
        let at = r.scan.started;
        let mut events = vec![];
        if let Some(prev) = last {
            if !present {
                let covered = reviews[prev].scan.observations.iter().any(|o| {
                    o.host_id == id && o.key == ObservationKey::Ip && covers(&r.scan, &o.value)
                });
                events.push(
                    if covered {
                        "Nie wykryto"
                    } else {
                        "Nie sprawdzono"
                    }
                    .into(),
                );
            } else {
                let calculated;
                let changes = if prev + 1 == i
                    && let Some(cached) = history.get(prev)
                {
                    cached
                } else {
                    calculated = diff(&reviews[prev], r);
                    &calculated
                };
                if prev + 1 != i {
                    events.push("Wykryto ponownie".into());
                }
                if let Some(fields) = changes.changed.get(&id) {
                    events.extend(fields.iter().map(describe));
                }
            }
        } else if present {
            events.push("Pojawił się".into());
        } else {
            continue;
        }
        if present {
            last = Some(i);
        }
        let unchanged = usize::from(events.is_empty());
        if unchanged > 0 {
            if let Some(prior) = out.last_mut().filter(|e| e.unchanged > 0) {
                prior.at = at;
                prior.unchanged += 1;
                prior.events[0] = format!("bez zmian w {} przeglądach", prior.unchanged);
                continue;
            }
            events.push("bez zmian".into());
        }
        out.push(TimelineEntry {
            at,
            events,
            unchanged,
        });
    }
    out.reverse();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn review(id: Uuid, ip: &str) -> Review {
        let mut s = Scan::new(1, ScanStatus::Complete);
        s.ranges = vec!["192.0.2.0/24".into()];
        s.observations.push(Observation {
            host_id: id,
            key: ObservationKey::Ip,
            value: ip.into(),
            at: 1,
            source: Source::Table,
        });
        Review::new(s, &[])
    }
    #[test]
    fn timeline_groups_only_adjacent_unchanged_reviews() {
        let id = Uuid::new_v4();
        let a = review(id, "192.0.2.9");
        let mut b = review(Uuid::new_v4(), "192.0.2.8");
        b.scan.status = ScanStatus::Stopped;
        let list = timeline(&[a.clone(), a.clone(), a.clone(), b, a], id);
        assert_eq!(list.len(), 4);
        assert_eq!(list[0].events, ["Wykryto ponownie"]);
        assert_eq!(list[1].events, ["Nie sprawdzono"]);
        assert_eq!(list[2].events, ["bez zmian w 2 przeglądach"]);
        assert_eq!(list[3].events, ["Pojawił się"]);
    }

    #[test]
    fn absence_needs_positive_coverage() {
        let id = Uuid::new_v4();
        let a = review(id, "192.0.2.5");
        let mut b = review(Uuid::new_v4(), "192.0.2.5");
        let d = diff(&a, &b);
        assert!(d.missing.contains(&id) && d.added.len() == 1 && d.possible.len() == 1);
        for status in [
            ScanStatus::Stopped,
            ScanStatus::Interrupted,
            ScanStatus::Import,
        ] {
            b.scan.status = status;
            let d = diff(&a, &b);
            assert!(d.missing.is_empty() && d.unchecked.contains(&id));
        }
        b.scan.status = ScanStatus::Complete;
        b.scan.ranges = vec!["192.0.2.128/25".into()];
        assert!(diff(&a, &b).unchecked.contains(&id));
        b.scan.ranges = vec!["192.0.2.4-192.0.2.5".into()];
        assert!(diff(&a, &b).missing.contains(&id));
        assert_eq!(
            diff(&a, &review(id, "192.0.2.6")).changed[&id][0].field,
            "IP"
        );
    }
    #[test]
    fn no_invented_port_closures() {
        let id = Uuid::new_v4();
        let mut a = review(id, "192.0.2.5");
        let mut b = a.clone();
        a.scan.services.push(Service {
            host_id: id,
            proto: "udp".into(),
            port: 161,
            state: PortState::Open,
            name: "SNMP".into(),
            banner: String::new(),
            at: 1,
        });
        assert!(diff(&a, &b).is_empty());
        b.scan.services.clone_from(&a.scan.services);
        b.scan.services[0].state = PortState::OpenOrFiltered;
        assert!(diff(&a, &b).is_empty());
        b.scan.services[0].state = PortState::Closed;
        assert_eq!(diff(&a, &b).changed[&id][0].field, "udp/161");
    }
    #[test]
    fn vanished_port_needs_a_probe() {
        let id = Uuid::new_v4();
        let mut a = review(id, "192.0.2.5");
        let mut b = a.clone();
        a.scan.services.push(Service {
            host_id: id,
            proto: "tcp".into(),
            port: 502,
            state: PortState::Open,
            name: "Modbus".into(),
            banner: String::new(),
            at: 1,
        });
        assert!(diff(&a, &b).is_empty());
        b.scan.flags.insert("tcp/502".into(), true);
        let d = diff(&a, &b);
        assert_eq!(d.changed[&id][0].field, "tcp/502");
        assert_eq!(d.changed[&id][0].after, "brak odpowiedzi");
        b.scan.status = ScanStatus::Stopped;
        assert!(diff(&a, &b).is_empty());
    }
}
