//! Plan działań naprawczych (D2). Zapisywany w `meta["actions"]` jako JSON z `"v":1`.
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::findings::Finding;

pub const META: &str = "actions";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    #[default]
    Open,
    InProgress,
    Closed,
    RiskAccepted,
}

impl Status {
    pub const ALL: [Self; 4] = [
        Self::Open,
        Self::InProgress,
        Self::Closed,
        Self::RiskAccepted,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "Otwarte",
            Self::InProgress => "W toku",
            Self::Closed => "Zamknięte",
            Self::RiskAccepted => "Ryzyko zaakceptowane",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Action {
    pub id: Uuid,
    #[serde(default)]
    pub finding_key: Option<String>,
    #[serde(default)]
    pub host: Option<Uuid>,
    pub title: String,
    #[serde(default)]
    pub owner: String,
    /// Termin `RRRR-MM-DD`.
    #[serde(default)]
    pub due: String,
    #[serde(default)]
    pub status: Status,
    #[serde(default)]
    pub note: String,
    pub created: i64,
    #[serde(default)]
    pub closed: Option<i64>,
    /// Ustalenie wróciło po zamknięciu działania.
    #[serde(default)]
    pub returned: bool,
    /// Ustalenia już nie ma: działanie można zamknąć.
    #[serde(default)]
    pub can_close: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actions {
    pub v: u8,
    pub items: Vec<Action>,
}

impl Default for Actions {
    fn default() -> Self {
        Self {
            v: 1,
            items: Vec::new(),
        }
    }
}

impl Actions {
    pub fn parse(text: Option<&str>) -> Self {
        text.and_then(|t| serde_json::from_str(t).ok())
            .unwrap_or_default()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{\"v\":1,\"items\":[]}".into())
    }

    /// Dodaje działanie z ustalenia. Zwraca istniejące, jeśli dla ustalenia jest już
    /// działanie, które nie zostało zamknięte.
    pub fn add_from_finding(&mut self, f: &Finding, now: i64) -> Uuid {
        let key = f.key();
        if let Some(a) = self.items.iter().find(|a| {
            a.finding_key.as_deref() == Some(key.as_str())
                && !matches!(a.status, Status::Closed | Status::RiskAccepted)
        }) {
            return a.id;
        }
        let action = Action {
            id: Uuid::new_v4(),
            finding_key: Some(key),
            host: Some(f.host),
            title: format!("{}: {}", f.title, f.recommendation),
            owner: String::new(),
            due: String::new(),
            status: Status::Open,
            note: String::new(),
            created: now,
            closed: None,
            returned: false,
            can_close: false,
        };
        let id = action.id;
        self.items.push(action);
        id
    }

    pub fn add_manual(&mut self, title: &str, now: i64) -> Uuid {
        let id = Uuid::new_v4();
        self.items.push(Action {
            id,
            finding_key: None,
            host: None,
            title: title.trim().to_owned(),
            owner: String::new(),
            due: String::new(),
            status: Status::Open,
            note: String::new(),
            created: now,
            closed: None,
            returned: false,
            can_close: false,
        });
        id
    }

    pub fn set_status(&mut self, id: Uuid, status: Status, now: i64) {
        if let Some(a) = self.items.iter_mut().find(|a| a.id == id) {
            a.status = status;
            a.can_close = false;
            if matches!(status, Status::Closed | Status::RiskAccepted) {
                a.closed = Some(now);
            } else {
                a.closed = None;
            }
            if status != Status::Open {
                a.returned = false;
            }
        }
    }

    /// Po nowej wizycie: zamknięte działanie z powracającym ustaleniem wraca do
    /// „Otwarte” ze znacznikiem, a otwarte działanie bez ustalenia dostaje podpowiedź
    /// „Można zamknąć”. Zwraca liczbę zmienionych działań.
    pub fn reconcile(&mut self, current: &BTreeSet<String>) -> usize {
        let mut changed = 0;
        for a in &mut self.items {
            let Some(key) = &a.finding_key else { continue };
            let present = current.contains(key);
            match (a.status, present) {
                (Status::Closed, true) => {
                    a.status = Status::Open;
                    a.closed = None;
                    a.returned = true;
                    changed += 1;
                }
                (Status::Open | Status::InProgress, false) if !a.can_close => {
                    a.can_close = true;
                    changed += 1;
                }
                (Status::Open | Status::InProgress, true) if a.can_close => {
                    a.can_close = false;
                    changed += 1;
                }
                _ => {}
            }
        }
        changed
    }

    pub fn is_overdue(a: &Action, now: i64) -> bool {
        matches!(a.status, Status::Open | Status::InProgress)
            && crate::findings::days_until(&a.due, now).is_some_and(|d| d < 0)
    }

    /// Kolejność wyświetlania wg terminu (D2): otwarte z najbliższym terminem najpierw,
    /// potem otwarte bez terminu, na końcu zamknięte.
    pub fn order_by_due(&self, now: i64) -> Vec<usize> {
        let mut order: Vec<usize> = (0..self.items.len()).collect();
        order.sort_by_key(|&k| {
            let a = &self.items[k];
            let open = matches!(a.status, Status::Open | Status::InProgress);
            let days = crate::findings::days_until(&a.due, now);
            (!open, days.is_none(), days.unwrap_or(0), k)
        });
        order
    }

    pub fn open_count(&self) -> usize {
        self.items
            .iter()
            .filter(|a| matches!(a.status, Status::Open | Status::InProgress))
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::{Nis2, Severity};

    fn finding(rule: &str) -> Finding {
        Finding {
            rule: rule.into(),
            host: Uuid::nil(),
            segment: Uuid::nil(),
            port: Some(("tcp".into(), 23)),
            severity: Severity::High,
            title: "Telnet otwarty".into(),
            evidence: String::new(),
            recommendation: "Wyłącz Telnet.".into(),
            nis2: vec![Nis2::H],
        }
    }

    #[test]
    fn adding_twice_returns_the_same_open_action() {
        let mut a = Actions::default();
        let f = finding("telnet");
        let first = a.add_from_finding(&f, 1);
        assert_eq!(a.add_from_finding(&f, 2), first);
        assert_eq!(a.items.len(), 1);
        assert!(a.items[0].title.contains("Wyłącz Telnet"));
        a.set_status(first, Status::Closed, 3);
        assert_ne!(
            a.add_from_finding(&f, 4),
            first,
            "po zamknięciu nowe działanie"
        );
    }

    #[test]
    fn closed_action_reopens_when_the_finding_returns() {
        let mut a = Actions::default();
        let f = finding("telnet");
        let id = a.add_from_finding(&f, 1);
        a.set_status(id, Status::Closed, 2);
        let none = BTreeSet::new();
        assert_eq!(a.reconcile(&none), 0);
        let now: BTreeSet<String> = [f.key()].into();
        assert_eq!(a.reconcile(&now), 1);
        let item = &a.items[0];
        assert_eq!(item.status, Status::Open);
        assert!(item.returned && item.closed.is_none());
        a.set_status(id, Status::InProgress, 5);
        assert!(!a.items[0].returned);
    }

    #[test]
    fn order_by_due_puts_the_nearest_open_deadline_first() {
        let mut a = Actions::default();
        for (title, due) in [
            ("bez terminu", ""),
            ("później", "2030-06-01"),
            ("wcześniej", "2030-01-01"),
            ("zamknięte", "2029-01-01"),
        ] {
            let id = a.add_manual(title, 1);
            if let Some(x) = a.items.iter_mut().find(|x| x.id == id) {
                x.due = due.into();
            }
        }
        let closed = a.items[3].id;
        a.set_status(closed, Status::Closed, 2);
        let titles: Vec<&str> = a
            .order_by_due(1_700_000_000_000)
            .into_iter()
            .map(|k| a.items[k].title.as_str())
            .collect();
        assert_eq!(titles, ["wcześniej", "później", "bez terminu", "zamknięte"]);
    }

    #[test]
    fn open_action_without_finding_gets_a_close_hint_once() {
        let mut a = Actions::default();
        let f = finding("telnet");
        let id = a.add_from_finding(&f, 1);
        let none = BTreeSet::new();
        assert_eq!(a.reconcile(&none), 1);
        assert!(a.items[0].can_close);
        assert_eq!(a.reconcile(&none), 0, "bez powtórnej zmiany");
        let now: BTreeSet<String> = [f.key()].into();
        assert_eq!(a.reconcile(&now), 1);
        assert!(!a.items[0].can_close);
        a.set_status(id, Status::RiskAccepted, 9);
        assert_eq!(a.reconcile(&now), 0);
    }

    #[test]
    fn manual_actions_are_untouched_and_overdue_is_detected() {
        let mut a = Actions::default();
        let id = a.add_manual("  Wymienić UPS ", 1);
        assert_eq!(a.reconcile(&BTreeSet::new()), 0);
        a.items[0].due = "2026-01-10".into();
        let day = 86_400_000;
        let after = 20_464 * day; // 2026-01-11
        assert!(Actions::is_overdue(&a.items[0], after));
        a.set_status(id, Status::Closed, 2);
        assert!(!Actions::is_overdue(&a.items[0], after));
        assert_eq!(a.items[0].title, "Wymienić UPS");
    }

    #[test]
    fn json_round_trip_keeps_version_and_ignores_garbage() {
        let mut a = Actions::default();
        a.add_manual("x", 1);
        let text = a.to_json();
        assert!(text.contains("\"v\":1"));
        assert_eq!(Actions::parse(Some(&text)), a);
        assert_eq!(Actions::parse(Some("{")), Actions::default());
        assert_eq!(Actions::parse(None), Actions::default());
    }
}
