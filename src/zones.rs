//! Widok Strefy (F3): węzły to segmenty, krawędzie to hosty łączące segmenty (C3)
//! oraz wynik testu separacji (C4).

use std::collections::{BTreeMap, BTreeSet};

use uuid::Uuid;

use crate::{
    findings::{Finding, Severity},
    scan::separation::{Matrix, Verdict},
    segments::{Segment, SegmentKind},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub id: Uuid,
    pub name: String,
    pub kind: SegmentKind,
    pub hosts: usize,
    pub worst: Option<Severity>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EdgeKind {
    /// Liczba hostów łączących oba segmenty.
    Bridge(usize),
    Separation(Verdict),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edge {
    pub a: Uuid,
    pub b: Uuid,
    pub kind: EdgeKind,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Zones {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
}

pub fn build(
    segments: &[Segment],
    host_segments: &[Uuid],
    findings: &[Finding],
    bridges: &BTreeMap<Uuid, Vec<Uuid>>,
    matrix: &Matrix,
) -> Zones {
    let mut ids: Vec<Uuid> = segments.iter().map(|s| s.id).collect();
    for s in host_segments {
        if !ids.contains(s) {
            ids.push(*s);
        }
    }
    let nodes = ids
        .iter()
        .map(|id| {
            let seg = segments.iter().find(|s| s.id == *id);
            Node {
                id: *id,
                name: crate::segments::name_of(segments, *id),
                kind: seg.map(|s| s.kind).unwrap_or_default(),
                hosts: host_segments.iter().filter(|s| *s == id).count(),
                worst: findings
                    .iter()
                    .filter(|f| f.segment == *id)
                    .map(|f| f.severity)
                    .max(),
            }
        })
        .collect();
    let mut pairs: BTreeMap<(Uuid, Uuid), usize> = BTreeMap::new();
    for segs in bridges.values() {
        let set: BTreeSet<Uuid> = segs.iter().copied().collect();
        let list: Vec<Uuid> = set.into_iter().collect();
        for (i, a) in list.iter().enumerate() {
            for b in &list[i + 1..] {
                *pairs.entry((*a, *b)).or_default() += 1;
            }
        }
    }
    let mut edges: Vec<Edge> = pairs
        .into_iter()
        .map(|((a, b), n)| Edge {
            a,
            b,
            kind: EdgeKind::Bridge(n),
        })
        .collect();
    edges.extend(matrix.cells.iter().map(|c| Edge {
        a: c.from,
        b: c.to,
        kind: EdgeKind::Separation(c.verdict()),
    }));
    Zones { nodes, edges }
}

/// Układ na okręgu o promieniu 1, środek w (0, 0); pierwszy węzeł u góry.
pub fn circle(n: usize) -> Vec<(f32, f32)> {
    match n {
        0 => Vec::new(),
        1 => vec![(0., 0.)],
        _ => (0..n)
            .map(|i| {
                let t = std::f32::consts::TAU * i as f32 / n as f32 - std::f32::consts::FRAC_PI_2;
                (t.cos(), t.sin())
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{findings::Nis2, scan::separation::Cell};

    fn finding(segment: Uuid, severity: Severity) -> Finding {
        Finding {
            rule: "telnet".into(),
            host: Uuid::new_v4(),
            segment,
            port: None,
            severity,
            title: String::new(),
            evidence: String::new(),
            recommendation: String::new(),
            nis2: vec![Nis2::H],
        }
    }

    #[test]
    fn nodes_count_hosts_and_take_the_worst_finding() {
        let (a, b) = (
            Segment::new("OT", SegmentKind::Vlan),
            Segment::new("Biuro", SegmentKind::Lan),
        );
        let hosts = [a.id, a.id, b.id];
        let f = [finding(a.id, Severity::Low), finding(a.id, Severity::High)];
        let z = build(
            &[a.clone(), b.clone()],
            &hosts,
            &f,
            &BTreeMap::new(),
            &Matrix::default(),
        );
        assert_eq!(z.nodes[0].hosts, 2);
        assert_eq!(z.nodes[0].worst, Some(Severity::High));
        assert_eq!(z.nodes[1].worst, None);
        assert!(z.edges.is_empty());
    }

    #[test]
    fn bridges_and_separation_become_edges() {
        let (a, b, c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let bridges = BTreeMap::from([
            (Uuid::new_v4(), vec![a, b]),
            (Uuid::new_v4(), vec![b, a, c]),
        ]);
        let m = Matrix::new(vec![Cell {
            from: a,
            to: c,
            tested: 1,
            reachable_icmp: vec![],
            reachable_tcp: vec![],
            at: 1,
        }]);
        let z = build(&[], &[a, b, c], &[], &bridges, &m);
        assert_eq!(z.nodes.len(), 3);
        let bridge_ab = z
            .edges
            .iter()
            .find(|e| matches!(e.kind, EdgeKind::Bridge(2)))
            .expect("most a-b");
        assert!(bridge_ab.a != bridge_ab.b);
        assert!(
            z.edges
                .iter()
                .any(|e| e.kind == EdgeKind::Separation(Verdict::Isolated))
        );
        assert_eq!(z.edges.len(), 4);
    }

    #[test]
    fn circle_layout_has_unit_radius() {
        assert!(circle(0).is_empty());
        assert_eq!(circle(1), vec![(0., 0.)]);
        for (x, y) in circle(5) {
            assert!(((x * x + y * y).sqrt() - 1.).abs() < 1e-5);
        }
    }
}
