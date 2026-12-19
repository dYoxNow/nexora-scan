//! Podsumowanie przeglądu (E6) i tekst powiadomienia po skanie (E5). Liczby pochodzą
//! z tych samych danych co widoki szczegółowe: ustaleń, planu i porównania.

use std::collections::BTreeMap;

use uuid::Uuid;

use crate::findings::{Finding, Severity};

pub const ORDER: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub hosts: usize,
    pub per_segment: Vec<(Uuid, usize)>,
    pub added: usize,
    pub missing: usize,
    pub changed: usize,
    /// Otwarte ustalenia (bez rozstrzygniętych) wg ważności, w kolejności `ORDER`.
    pub by_severity: [usize; 5],
    /// Do 10 najważniejszych otwartych ustaleń.
    pub top: Vec<Finding>,
    pub checked: usize,
    pub unchecked: Vec<Uuid>,
    pub interrupted: usize,
}

pub struct Input<'a> {
    pub hosts: usize,
    /// Segment każdego hosta przeglądu.
    pub host_segments: Vec<Uuid>,
    pub added: usize,
    pub missing: usize,
    pub changed: usize,
    pub findings: &'a [Finding],
    pub decided: &'a dyn Fn(&str) -> bool,
    pub planned: &'a [Uuid],
    pub done_segments: &'a [Uuid],
    pub interrupted: usize,
}

pub fn build(i: &Input<'_>) -> Summary {
    let mut per: BTreeMap<Uuid, usize> = BTreeMap::new();
    for s in &i.host_segments {
        *per.entry(*s).or_default() += 1;
    }
    let mut open: Vec<&Finding> = i
        .findings
        .iter()
        .filter(|f| !(i.decided)(&f.key()))
        .collect();
    open.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.host.cmp(&b.host))
    });
    let mut by_severity = [0; 5];
    for f in &open {
        if let Some(n) = ORDER.iter().position(|s| *s == f.severity) {
            by_severity[n] += 1;
        }
    }
    let unchecked: Vec<Uuid> = i
        .planned
        .iter()
        .filter(|s| !i.done_segments.contains(s))
        .copied()
        .collect();
    Summary {
        hosts: i.hosts,
        per_segment: per.into_iter().collect(),
        added: i.added,
        missing: i.missing,
        changed: i.changed,
        by_severity,
        top: open.into_iter().take(10).cloned().collect(),
        checked: i.done_segments.len(),
        unchecked,
        interrupted: i.interrupted,
    }
}

impl Summary {
    pub fn findings(&self) -> usize {
        self.by_severity.iter().sum()
    }

    pub fn high(&self) -> usize {
        self.by_severity[0] + self.by_severity[1]
    }
}

/// Treść powiadomienia: „Skan zakończony: <segment> · N hostów · K ustaleń (W wysokich)”.
pub fn notification(segment: &str, hosts: usize, findings: usize, high: usize) -> String {
    format!(
        "Skan zakończony: {segment} · {hosts} {} · {findings} {} ({high} {})",
        plural(hosts, "host", "hosty", "hostów"),
        plural(findings, "ustalenie", "ustalenia", "ustaleń"),
        plural(high, "wysokie", "wysokie", "wysokich"),
    )
}

fn plural(n: usize, one: &'static str, few: &'static str, many: &'static str) -> &'static str {
    match (n, n % 10, n % 100) {
        (1, _, _) => one,
        (_, 2..=4, r) if !(12..=14).contains(&r) => few,
        _ => many,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::Nis2;

    fn finding(rule: &str, severity: Severity) -> Finding {
        Finding {
            rule: rule.into(),
            host: Uuid::from_u128(1),
            segment: Uuid::nil(),
            port: None,
            severity,
            title: rule.into(),
            evidence: String::new(),
            recommendation: String::new(),
            nis2: vec![Nis2::H],
        }
    }

    #[test]
    fn counts_match_open_findings_and_top_is_sorted_and_capped() {
        let mut list: Vec<Finding> = (0..12)
            .map(|i| finding(&format!("r{i:02}"), Severity::Low))
            .collect();
        list.push(finding("krytyczne", Severity::Critical));
        list.push(finding("wysokie", Severity::High));
        let decided = finding("r00", Severity::Low).key();
        let (a, b) = (Uuid::from_u128(10), Uuid::from_u128(11));
        let s = build(&Input {
            hosts: 5,
            host_segments: vec![a, a, b, a, b],
            added: 1,
            missing: 2,
            changed: 3,
            findings: &list,
            decided: &|k| k == decided,
            planned: &[a, b, Uuid::from_u128(12)],
            done_segments: &[a, b],
            interrupted: 1,
        });
        assert_eq!(s.by_severity, [1, 1, 0, 11, 0]);
        assert_eq!(s.findings(), 13);
        assert_eq!(s.high(), 2);
        assert_eq!(s.top.len(), 10);
        assert_eq!(s.top[0].rule, "krytyczne");
        assert_eq!(s.top[1].rule, "wysokie");
        assert!(s.top.iter().all(|f| f.rule != "r00"));
        assert_eq!(s.per_segment, vec![(a, 3), (b, 2)]);
        assert_eq!(s.unchecked, vec![Uuid::from_u128(12)]);
        assert_eq!((s.added, s.missing, s.changed, s.interrupted), (1, 2, 3, 1));
    }

    #[test]
    fn notification_text_uses_polish_plurals() {
        assert_eq!(
            notification("Sieć OT", 1, 1, 0),
            "Skan zakończony: Sieć OT · 1 host · 1 ustalenie (0 wysokich)"
        );
        assert_eq!(
            notification("Biuro", 23, 4, 2),
            "Skan zakończony: Biuro · 23 hosty · 4 ustalenia (2 wysokie)"
        );
        assert_eq!(
            notification("Biuro", 12, 5, 1),
            "Skan zakończony: Biuro · 12 hostów · 5 ustaleń (1 wysokie)"
        );
    }
}
