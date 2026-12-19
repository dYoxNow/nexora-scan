//! Hosty widoczne w kilku segmentach jednej wizyty (C3). Host jest „mostem” tylko przy
//! mocnym dowodzie: ten sam numer seryjny albo ten sam MAC globalny (nie lokalnie
//! administrowany) zaobserwowany w skanach dwóch segmentów. Sam sysName nie wystarcza,
//! bo dwa różne urządzenia często dostają tę samą nazwę.

use std::collections::{BTreeMap, BTreeSet};

use uuid::Uuid;

use crate::{
    classify::{Review, index},
    model::ObservationKey,
};

/// MAC unicast z wyzerowanym bitem „administrowany lokalnie” (0x02 w pierwszym oktecie).
pub fn is_global_mac(mac: &str) -> bool {
    let hex: String = mac.chars().filter(char::is_ascii_hexdigit).collect();
    if hex.len() != 12 || hex.chars().all(|c| c == '0') {
        return false;
    }
    u8::from_str_radix(&hex[..2], 16).is_ok_and(|b| b & 0x03 == 0)
}

fn normal(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_lowercase()
}

/// Host → segmenty, w których go widziano, dla hostów z mocnym dowodem łączenia segmentów.
/// Wejście: skany jednej wizyty z segmentem, w którym je wykonano.
pub fn detect(scans: &[(&Review, Uuid)]) -> BTreeMap<Uuid, Vec<Uuid>> {
    // host → segment → dowody (seria, MAC globalny)
    let mut seen: BTreeMap<Uuid, BTreeMap<Uuid, BTreeSet<String>>> = BTreeMap::new();
    for (review, segment) in scans {
        for (host, e) in index(&review.scan) {
            let proofs = seen.entry(host).or_default().entry(*segment).or_default();
            for s in e.values(ObservationKey::Serial) {
                let s = normal(s);
                if !s.is_empty() {
                    proofs.insert(format!("serial:{s}"));
                }
            }
            for m in e.values(ObservationKey::Mac) {
                if is_global_mac(m) {
                    proofs.insert(format!("mac:{}", normal(m)));
                }
            }
        }
    }
    let mut out = BTreeMap::new();
    for (host, per_segment) in seen {
        if per_segment.len() < 2 {
            continue;
        }
        // Wspólny dowód musi wystąpić w co najmniej dwóch segmentach.
        let mut count: BTreeMap<&String, usize> = BTreeMap::new();
        for proofs in per_segment.values() {
            for p in proofs {
                *count.entry(p).or_default() += 1;
            }
        }
        if count.values().any(|n| *n >= 2) {
            out.insert(host, per_segment.keys().copied().collect());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Observation, Scan, ScanStatus, Source};

    fn review(host: Uuid, rows: &[(ObservationKey, &str)]) -> Review {
        let mut scan = Scan::new(1, ScanStatus::Complete);
        for (key, value) in rows {
            scan.observations.push(Observation {
                host_id: host,
                source: Source::Arp,
                key: *key,
                value: (*value).to_owned(),
                at: 1,
            });
        }
        Review::new(scan, &[])
    }

    #[test]
    fn global_mac_excludes_locally_administered_and_empty() {
        assert!(is_global_mac("00:11:22:33:44:55"));
        assert!(!is_global_mac("02:11:22:33:44:55"));
        assert!(!is_global_mac("00:00:00:00:00:00"));
        assert!(!is_global_mac("bad"));
    }

    #[test]
    fn plc_with_two_cards_and_one_serial_is_a_bridge() {
        let (host, a, b) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let r1 = review(host, &[(ObservationKey::Serial, "SN-1")]);
        let r2 = review(host, &[(ObservationKey::Serial, "sn 1")]);
        let found = detect(&[(&r1, a), (&r2, b)]);
        assert_eq!(found[&host].len(), 2);
    }

    #[test]
    fn same_name_without_shared_proof_is_not_a_bridge() {
        let (host, a, b) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let r1 = review(host, &[(ObservationKey::Name, "sw1")]);
        let r2 = review(host, &[(ObservationKey::Name, "sw1")]);
        assert!(detect(&[(&r1, a), (&r2, b)]).is_empty());
        let r3 = review(host, &[(ObservationKey::Mac, "02:aa:bb:cc:dd:ee")]);
        let r4 = review(host, &[(ObservationKey::Mac, "02:aa:bb:cc:dd:ee")]);
        assert!(detect(&[(&r3, a), (&r4, b)]).is_empty());
    }

    #[test]
    fn one_segment_is_never_a_bridge() {
        let (host, a) = (Uuid::new_v4(), Uuid::new_v4());
        let r1 = review(host, &[(ObservationKey::Mac, "00:11:22:33:44:55")]);
        let r2 = review(host, &[(ObservationKey::Mac, "00:11:22:33:44:55")]);
        assert!(detect(&[(&r1, a), (&r2, a)]).is_empty());
    }
}
