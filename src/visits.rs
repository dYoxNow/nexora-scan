//! Przegląd jako wizyta: kilka skanów w różnych segmentach w jednym badaniu.
//!
//! Zapis w `meta["visits"]` (`{"v":1,"items":[…]}`). Skany z projektów 3.0 bez wizyty
//! stają się osobnymi wizytami, więc historia przeglądów wygląda jak dotąd.

use crate::classify::Review;
use crate::model::{Host, ScanStatus};
use crate::segments::{self, MAIN, Segment};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

pub const META: &str = "visits";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    /// Odkrywanie nowej sieci i wstępny audyt.
    Discovery,
    /// Okresowy przegląd znanej sieci.
    #[default]
    Periodic,
}

impl Purpose {
    pub fn label_pl(self) -> &'static str {
        match self {
            Self::Discovery => "Odkrywanie i audyt wstępny",
            Self::Periodic => "Przegląd okresowy",
        }
    }
}

/// Dane skanu w wizycie poza samym skanem (D3).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanNote {
    /// Punkt podłączenia, np. „szafa R2 port 14”.
    pub attachment: String,
}

/// Metryka przeglądu (D3).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VisitMeta {
    pub operator: String,
    pub client: String,
    pub order_no: String,
    pub consent: bool,
    pub consent_at: Option<i64>,
    pub app_version: String,
    pub notes: String,
    pub scans: BTreeMap<Uuid, ScanNote>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Visit {
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub purpose: Purpose,
    pub started: i64,
    #[serde(default)]
    pub closed: Option<i64>,
    #[serde(default)]
    pub scans: Vec<Uuid>,
    #[serde(default)]
    pub planned_segments: Vec<Uuid>,
    #[serde(default)]
    pub template_id: Option<String>,
    #[serde(default)]
    pub meta: VisitMeta,
}

impl Visit {
    pub fn new(name: impl Into<String>, purpose: Purpose, started: i64) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            purpose,
            started,
            closed: None,
            scans: Vec::new(),
            planned_segments: Vec::new(),
            template_id: None,
            meta: VisitMeta {
                app_version: env!("CARGO_PKG_VERSION").into(),
                ..Default::default()
            },
        }
    }

    pub fn is_open(&self) -> bool {
        self.closed.is_none()
    }
}

#[derive(Serialize, Deserialize)]
struct Stored {
    v: u32,
    items: Vec<Visit>,
}

pub fn parse(json: Option<&str>) -> Vec<Visit> {
    json.and_then(|j| serde_json::from_str::<Stored>(j).ok())
        .filter(|s| s.v == 1)
        .map(|s| s.items)
        .unwrap_or_default()
}

pub fn to_json(items: &[Visit]) -> String {
    serde_json::to_string(&Stored {
        v: 1,
        items: items.to_vec(),
    })
    .unwrap_or_default()
}

/// Uzupełnia zapisane wizyty: usuwa nieistniejące skany, a każdy skan bez wizyty dostaje
/// własną, zamkniętą wizytę (zgodność z historią 3.0). Wynik posortowany po starcie.
pub fn assign(scans: &[Review], stored: Vec<Visit>) -> Vec<Visit> {
    let known: BTreeSet<Uuid> = scans.iter().map(|r| r.scan.id).collect();
    let mut visits: Vec<Visit> = stored
        .into_iter()
        .map(|mut v| {
            v.scans.retain(|s| known.contains(s));
            v
        })
        .filter(|v| !v.scans.is_empty() || v.is_open())
        .collect();
    let mut used: BTreeSet<Uuid> = BTreeSet::new();
    for v in &mut visits {
        v.scans.retain(|s| used.insert(*s));
    }
    for r in scans {
        if !used.contains(&r.scan.id) {
            let mut v = Visit::new(
                crate::domain::local(r.scan.started),
                Purpose::Periodic,
                r.scan.started,
            );
            v.id = r.scan.id;
            v.scans.push(r.scan.id);
            v.closed = Some(r.scan.finished.unwrap_or(r.scan.started));
            v.meta.app_version.clear();
            visits.push(v);
        }
    }
    let started: BTreeMap<Uuid, i64> = scans.iter().map(|r| (r.scan.id, r.scan.started)).collect();
    for v in &mut visits {
        v.scans
            .sort_by_key(|s| started.get(s).copied().unwrap_or_default());
        if let Some(first) = v.scans.first().and_then(|s| started.get(s)) {
            v.started = v.started.min(*first);
        }
    }
    visits.sort_by_key(|v| (v.started, v.id));
    visits
}

/// Łączy skany wizyty w jeden przegląd. Dla hosta obecnego w kilku skanach bierze dane
/// z najnowszego. Status `Complete` tylko wtedy, gdy każdy planowany segment (albo każdy
/// segment ze skanów, gdy planu brak) ma zakończony skan.
pub fn merged(visit: &Visit, scans: &[&Review], segment_of: impl Fn(Uuid) -> Uuid) -> Review {
    let mut ordered: Vec<&Review> = scans.to_vec();
    ordered.sort_by_key(|r| (r.scan.started, r.scan.id));
    let Some(last) = ordered.last() else {
        let mut scan = crate::model::Scan::new(visit.started, ScanStatus::Interrupted);
        scan.id = visit.id;
        return Review {
            scan,
            hosts: Vec::new(),
        };
    };
    if ordered.len() == 1 {
        let mut r = (*last).clone();
        let segment = segment_of(r.scan.id);
        let complete = r.scan.status == ScanStatus::Complete
            && visit
                .planned_segments
                .iter()
                .all(|planned| *planned == segment);
        if !complete && r.scan.status == ScanStatus::Complete {
            r.scan.status = ScanStatus::Stopped;
        }
        if r.scan.status == ScanStatus::Complete {
            r.scan
                .coverage
                .insert(Segment::scope(segment), r.scan.ranges.clone());
        } else {
            r.scan.coverage.insert(Segment::scope(segment), Vec::new());
        }
        return r;
    }
    let mut scan = last.scan.clone();
    scan.started = ordered[0].scan.started;
    scan.finished = ordered.iter().filter_map(|r| r.scan.finished).max();
    scan.observations.clear();
    scan.services.clear();
    scan.links.clear();
    scan.imports.clear();
    scan.ranges.clear();
    scan.flags.clear();
    scan.coverage.clear();
    let mut profiles: Vec<String> = Vec::new();
    let mut taken: BTreeSet<Uuid> = BTreeSet::new();
    let mut hosts: BTreeMap<Uuid, Host> = BTreeMap::new();
    let mut complete_segments: BTreeSet<Uuid> = BTreeSet::new();
    let mut seen_segments: BTreeSet<Uuid> = BTreeSet::new();
    for r in ordered.iter().rev() {
        let segment = segment_of(r.scan.id);
        seen_segments.insert(segment);
        let present: BTreeSet<Uuid> = r
            .scan
            .observations
            .iter()
            .map(|o| o.host_id)
            .chain(r.scan.services.iter().map(|s| s.host_id))
            .collect();
        let fresh: BTreeSet<Uuid> = present.difference(&taken).copied().collect();
        scan.observations.extend(
            r.scan
                .observations
                .iter()
                .filter(|o| fresh.contains(&o.host_id))
                .cloned(),
        );
        scan.services.extend(
            r.scan
                .services
                .iter()
                .filter(|s| fresh.contains(&s.host_id))
                .cloned(),
        );
        for l in &r.scan.links {
            if !scan.links.contains(l) {
                scan.links.push(l.clone());
            }
        }
        scan.imports.extend(r.scan.imports.iter().cloned());
        for range in &r.scan.ranges {
            if !scan.ranges.contains(range) {
                scan.ranges.push(range.clone());
            }
        }
        for (k, v) in &r.scan.flags {
            *scan.flags.entry(k.clone()).or_default() |= *v;
        }
        if !profiles.contains(&r.scan.profile) {
            profiles.push(r.scan.profile.clone());
        }
        let entry = scan.coverage.entry(Segment::scope(segment)).or_default();
        if r.scan.status == ScanStatus::Complete {
            complete_segments.insert(segment);
            for range in &r.scan.ranges {
                if !entry.contains(range) {
                    entry.push(range.clone());
                }
            }
        }
        for h in &r.hosts {
            if fresh.contains(&h.id) {
                hosts.insert(h.id, h.clone());
            }
        }
        taken.extend(fresh);
    }
    let required: BTreeSet<Uuid> = if visit.planned_segments.is_empty() {
        seen_segments
    } else {
        visit.planned_segments.iter().copied().collect()
    };
    scan.status = if required.is_subset(&complete_segments) {
        ScanStatus::Complete
    } else if ordered
        .iter()
        .any(|r| r.scan.status == ScanStatus::Interrupted)
    {
        ScanStatus::Interrupted
    } else {
        ScanStatus::Stopped
    };
    profiles.reverse();
    scan.profile = profiles.join(" + ");
    scan.observations.sort_by_key(|o| o.at);
    Review {
        scan,
        hosts: hosts.into_values().collect(),
    }
}

/// Cele wznowienia przerwanego skanu (E4): hosty, które odpowiedziały, ale nie mają jeszcze
/// zbadanych portów. Gdy skan przerwano w trakcie wykrywania (brak jakichkolwiek usług),
/// wznowienie obejmuje pierwotne zakresy.
pub fn resume_targets(review: &Review) -> Vec<String> {
    use crate::model::ObservationKey;
    if review.scan.services.is_empty() {
        return review.scan.ranges.clone();
    }
    let probed: BTreeSet<Uuid> = review.scan.services.iter().map(|s| s.host_id).collect();
    let mut out: Vec<String> = review
        .scan
        .observations
        .iter()
        .filter(|o| o.key == ObservationKey::Ip && !probed.contains(&o.host_id))
        .filter_map(|o| o.value.parse::<std::net::IpAddr>().ok())
        .map(|ip| match ip {
            std::net::IpAddr::V4(v4) => format!("{v4}/32"),
            std::net::IpAddr::V6(v6) => format!("{v6}/128"),
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Segmenty planowane, a niezbadane (bez zakończonego skanu) w wizycie.
pub fn unchecked_segments(
    visit: &Visit,
    scans: &[&Review],
    segment_of: impl Fn(Uuid) -> Uuid,
) -> Vec<Uuid> {
    let done: BTreeSet<Uuid> = scans
        .iter()
        .filter(|r| r.scan.status == ScanStatus::Complete)
        .map(|r| segment_of(r.scan.id))
        .collect();
    visit
        .planned_segments
        .iter()
        .filter(|s| !done.contains(s))
        .copied()
        .collect()
}

/// Wizyta dla nowego skanu: ostatnia otwarta albo nowa.
pub fn current_open(visits: &[Visit]) -> Option<usize> {
    visits.iter().rposition(Visit::is_open)
}

/// Segment hosta w przeglądzie złożonym (z obserwacji).
pub fn host_segment(review: &Review, host: Uuid) -> Uuid {
    segments::of_host(&review.scan, host)
}

/// Domyślny segment skanu bez wpisu.
pub fn default_segment() -> Uuid {
    MAIN
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::correlate::correlate;
    use crate::diff::diff;
    use crate::model::*;

    fn scan(ips: &[&str], macs: &[&str], segment: Uuid, ranges: &str, started: i64) -> Scan {
        let mut s = Scan::new(started, ScanStatus::Complete);
        s.ranges = vec![ranges.into()];
        for (ip, mac) in ips.iter().zip(macs) {
            let id = Uuid::new_v4();
            for (key, value) in [(ObservationKey::Ip, ip), (ObservationKey::Mac, mac)] {
                s.observations.push(Observation {
                    host_id: id,
                    source: Source::Arp,
                    key,
                    value: (*value).into(),
                    at: started,
                });
            }
        }
        segments::tag(&mut s, segment);
        s
    }

    #[test]
    fn resume_targets_only_hosts_without_probed_ports() {
        let seg = Uuid::new_v4();
        let mut s = scan(
            &["192.168.1.10", "192.168.1.11"],
            &["00:11:22:00:00:01", "00:11:22:00:00:02"],
            seg,
            "192.168.1.0/24",
            10,
        );
        s.status = ScanStatus::Interrupted;
        // Przerwanie w trakcie wykrywania: wznowienie całego zakresu.
        let r = Review {
            scan: s.clone(),
            hosts: vec![],
        };
        assert_eq!(resume_targets(&r), vec!["192.168.1.0/24".to_owned()]);
        let first = s
            .observations
            .iter()
            .find(|o| o.value == "192.168.1.10")
            .map(|o| o.host_id)
            .unwrap();
        s.services.push(Service {
            host_id: first,
            proto: "tcp".into(),
            port: 80,
            state: PortState::Open,
            name: String::new(),
            banner: String::new(),
            at: 11,
        });
        let r = Review {
            scan: s,
            hosts: vec![],
        };
        assert_eq!(resume_targets(&r), vec!["192.168.1.11/32".to_owned()]);
    }

    #[test]
    fn same_addressing_in_two_segments_does_not_conflict() {
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let ips = ["192.168.1.10", "192.168.1.11"];
        let mut history: Vec<Review> = Vec::new();
        let r1 = correlate(
            scan(
                &ips,
                &["00:11:22:00:00:01", "00:11:22:00:00:02"],
                a,
                "192.168.1.0/24",
                10,
            ),
            &history,
            &[],
        );
        history.push(r1.clone());
        let r2 = correlate(
            scan(
                &ips,
                &["00:11:22:00:00:03", "00:11:22:00:00:04"],
                b,
                "192.168.1.0/24",
                20,
            ),
            &history,
            &[],
        );
        history.push(r2.clone());
        let mut v = Visit::new("Wizyta", Purpose::Discovery, 10);
        v.scans = vec![r1.scan.id, r2.scan.id];
        let seg = |id: Uuid| if id == r1.scan.id { a } else { b };
        let m = merged(&v, &[&r1, &r2], seg);
        assert_eq!(m.hosts.len(), 4);
        assert!(
            crate::correlate::warnings(&m.scan)
                .values()
                .all(|w| !w.contains(&"konflikt IP"))
        );
        // Ten sam host drugi raz w tym samym segmencie → jeden host.
        let r3 = correlate(
            scan(&ips[..1], &["00:11:22:00:00:01"], a, "192.168.1.0/24", 30),
            &history,
            &[],
        );
        assert_eq!(
            r3.hosts[0].id,
            r1.hosts
                .iter()
                .find(|h| {
                    r1.scan
                        .observations
                        .iter()
                        .any(|o| o.host_id == h.id && o.value == "00:11:22:00:00:01")
                })
                .unwrap()
                .id
        );
    }

    #[test]
    fn segment_missing_in_next_visit_is_unchecked_not_gone() {
        let x = Uuid::new_v4();
        let y = Uuid::new_v4();
        let rx = correlate(
            scan(&["10.0.0.2"], &["00:11:22:00:00:0a"], x, "10.0.0.0/24", 10),
            &[],
            &[],
        );
        let ry = correlate(
            scan(&["10.0.1.2"], &["00:11:22:00:00:0b"], y, "10.0.1.0/24", 11),
            std::slice::from_ref(&rx),
            &[],
        );
        let mut va = Visit::new("A", Purpose::Periodic, 10);
        va.scans = vec![rx.scan.id, ry.scan.id];
        va.planned_segments = vec![x, y];
        let history = vec![rx.clone(), ry.clone()];
        let rx2 = correlate(
            scan(&["10.0.0.2"], &["00:11:22:00:00:0a"], x, "10.0.0.0/24", 50),
            &history,
            &[],
        );
        let mut vb = Visit::new("B", Purpose::Periodic, 50);
        vb.scans = vec![rx2.scan.id];
        vb.planned_segments = vec![x];
        let seg = |id: Uuid| {
            if id == ry.scan.id { y } else { x }
        };
        let a = merged(&va, &[&rx, &ry], seg);
        let b = merged(&vb, &[&rx2], seg);
        assert_eq!(a.scan.status, ScanStatus::Complete);
        assert_eq!(a.hosts.len(), 2);
        let d = diff(&a, &b);
        let host_y = ry.hosts[0].id;
        assert!(d.unchecked.contains(&host_y), "{d:?}");
        assert!(d.missing.is_empty());
        assert!(d.added.is_empty());
        // Planowany segment bez skanu: przegląd nie jest kompletny.
        vb.planned_segments = vec![x, y];
        assert_ne!(merged(&vb, &[&rx2], seg).scan.status, ScanStatus::Complete);
        assert_eq!(unchecked_segments(&vb, &[&rx2], seg), vec![y]);
    }

    #[test]
    fn legacy_scans_become_single_visits() {
        let r1 = Review::new(Scan::new(5, ScanStatus::Complete), &[]);
        let r2 = Review::new(Scan::new(9, ScanStatus::Stopped), &[]);
        let visits = assign(&[r1.clone(), r2.clone()], vec![]);
        assert_eq!(visits.len(), 2);
        assert_eq!(visits[0].scans, [r1.scan.id]);
        assert_eq!(visits[0].id, r1.scan.id);
        assert!(!visits[1].is_open());
        let json = to_json(&visits);
        assert_eq!(parse(Some(&json)), visits);
        // Single-scan merge keeps the scan as is apart from coverage.
        let m = merged(&visits[0], &[&r1], |_| MAIN);
        assert_eq!(m.scan.id, r1.scan.id);
        assert_eq!(m.scan.observations, r1.scan.observations);
        assert_eq!(current_open(&visits), None);
    }
}
