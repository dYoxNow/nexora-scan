//! Raport przeglądu (D4): ustalenia, plan działań i rejestr zasobów jako ZIP z CSV i JSON
//! oraz suma SHA-256 do późniejszego sprawdzenia, że plik nie został zmieniony.
//! Raport zawiera dowody. Nie stwierdza zgodności z przepisami.

use std::{
    collections::BTreeMap,
    io::{Cursor, Write},
};

use anyhow::{Result, anyhow};
use serde_json::json;
use uuid::Uuid;

use crate::{
    actions::Actions,
    classify::Review,
    findings::{Decision, DecisionState, Finding, Nis2},
    reports::offline::encode,
    system::snmp_crypto::{Hash, digest},
    visits::Visit,
};

pub const DISCLAIMER: &str = "Raport zawiera dowody zebrane skanem. Nie stwierdza zgodności z NIS2 ani z ustawą o krajowym systemie cyberbezpieczeństwa.";

pub struct Input<'a> {
    pub site: &'a str,
    pub operator: &'a str,
    pub visit: Option<&'a Visit>,
    pub review: &'a Review,
    pub findings: &'a [Finding],
    pub decisions: &'a BTreeMap<String, Decision>,
    pub actions: &'a Actions,
    pub names: &'a BTreeMap<Uuid, String>,
    pub now: i64,
}

fn host_name(i: &Input<'_>, id: Uuid) -> String {
    i.names.get(&id).cloned().unwrap_or_default()
}

fn port_text(f: &Finding) -> String {
    f.port
        .as_ref()
        .map(|(proto, n)| format!("{n}/{proto}"))
        .unwrap_or_default()
}

fn decision_text(d: Option<&Decision>) -> &'static str {
    match d.map(|d| d.state) {
        Some(DecisionState::Accepted) => "ryzyko zaakceptowane",
        Some(DecisionState::FalsePositive) => "fałszywy alarm",
        None => "",
    }
}

fn letters(f: &Finding) -> String {
    f.nis2
        .iter()
        .map(|n| n.letter().to_string())
        .collect::<Vec<_>>()
        .join(",")
}

pub fn json(i: &Input<'_>) -> Result<Vec<u8>> {
    let open: Vec<&Finding> = i
        .findings
        .iter()
        .filter(|f| !i.decisions.contains_key(&f.key()))
        .collect();
    let mut by_severity = BTreeMap::new();
    for f in &open {
        *by_severity.entry(f.severity.label()).or_insert(0usize) += 1;
    }
    let nis2: Vec<_> = [
        Nis2::A,
        Nis2::B,
        Nis2::C,
        Nis2::D,
        Nis2::E,
        Nis2::F,
        Nis2::G,
        Nis2::H,
        Nis2::I,
        Nis2::J,
    ]
    .iter()
    .map(|n| {
        json!({
            "litera": n.letter().to_string(),
            "obszar": n.label(),
            "ustalenia": open.iter().filter(|f| f.nis2.contains(n)).count(),
        })
    })
    .collect();
    let value = json!({
        "v": 1,
        "obiekt": i.site,
        "wykonawca": i.operator,
        "wygenerowano": crate::domain::iso(i.now),
        "przeglad": crate::domain::iso(i.review.scan.started),
        "wizyta": i.visit.map(|v| json!({
            "nazwa": v.name,
            "zlecenie": v.meta.order_no,
            "klient": v.meta.client,
            "zgoda": v.meta.consent,
            "zgoda_czas": v.meta.consent_at.map(crate::domain::iso),
            "wersja_programu": v.meta.app_version,
        })),
        "zastrzezenie": DISCLAIMER,
        "podsumowanie": by_severity,
        "nis2": nis2,
        "ustalenia": i.findings.iter().map(|f| {
            let key = f.key();
            json!({
                "klucz": key,
                "regula": f.rule,
                "waznosc": f.severity.label(),
                "tytul": f.title,
                "host": host_name(i, f.host),
                "port": port_text(f),
                "dowod": f.evidence,
                "zalecenie": f.recommendation,
                "nis2": letters(f),
                "decyzja": decision_text(i.decisions.get(&key)),
                "uzasadnienie": i.decisions.get(&key).map(|d| d.note.clone()),
            })
        }).collect::<Vec<_>>(),
        "plan_dzialan": i.actions.items,
    });
    Ok(serde_json::to_vec_pretty(&value)?)
}

fn findings_csv(i: &Input<'_>) -> Result<Vec<u8>> {
    let mut rows = vec![
        [
            "Ważność",
            "Ustalenie",
            "Host",
            "Port",
            "Dowód",
            "Zalecenie",
            "NIS2",
            "Decyzja",
            "Uzasadnienie",
        ]
        .map(String::from)
        .to_vec(),
    ];
    let mut sorted: Vec<&Finding> = i.findings.iter().collect();
    sorted.sort_by_key(|f| std::cmp::Reverse(f.severity));
    for f in sorted {
        let d = i.decisions.get(&f.key());
        rows.push(vec![
            f.severity.label().into(),
            f.title.clone(),
            host_name(i, f.host),
            port_text(f),
            f.evidence.clone(),
            f.recommendation.clone(),
            letters(f),
            decision_text(d).into(),
            d.map(|d| d.note.clone()).unwrap_or_default(),
        ]);
    }
    encode(rows)
}

fn actions_csv(i: &Input<'_>) -> Result<Vec<u8>> {
    let mut rows = vec![
        [
            "Działanie",
            "Host",
            "Odpowiedzialny",
            "Termin",
            "Status",
            "Po terminie",
            "Notatka",
        ]
        .map(String::from)
        .to_vec(),
    ];
    for a in &i.actions.items {
        rows.push(vec![
            a.title.clone(),
            a.host.map(|h| host_name(i, h)).unwrap_or_default(),
            a.owner.clone(),
            a.due.clone(),
            a.status.label().into(),
            if Actions::is_overdue(a, i.now) {
                "tak"
            } else {
                "nie"
            }
            .into(),
            a.note.clone(),
        ]);
    }
    encode(rows)
}

fn assets_csv(i: &Input<'_>) -> Result<Vec<u8>> {
    let mut rows = vec![
        [
            "Host",
            "Numer inwentarzowy",
            "Właściciel",
            "Krytyczność",
            "Funkcja",
            "Koniec wsparcia",
            "Zweryfikowano",
        ]
        .map(String::from)
        .to_vec(),
    ];
    for h in &i.review.hosts {
        let a = &h.asset;
        if a.is_empty() {
            continue;
        }
        rows.push(vec![
            host_name(i, h.id),
            a.asset_id.clone(),
            a.owner.clone(),
            a.criticality.label().into(),
            a.function.clone(),
            a.eol.clone(),
            a.verified.map(crate::domain::iso).unwrap_or_default(),
        ]);
    }
    encode(rows)
}

/// Archiwum raportu: `przeglad.json`, `ustalenia.csv`, `plan-dzialan.csv`, `aktywa.csv`.
pub fn bundle(i: &Input<'_>) -> Result<Vec<u8>> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let files = [
        ("przeglad.json", json(i)?),
        ("ustalenia.csv", findings_csv(i)?),
        ("plan-dzialan.csv", actions_csv(i)?),
        ("aktywa.csv", assets_csv(i)?),
    ];
    for (name, data) in files {
        zip.start_file(
            name,
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated),
        )?;
        zip.write_all(&data)?;
    }
    Ok(zip.finish()?.into_inner())
}

pub fn sha256_hex(data: &[u8]) -> Result<String> {
    let sum =
        digest(Hash::Sha256, &[data]).ok_or_else(|| anyhow!("Nie udało się policzyć SHA-256."))?;
    Ok(sum.iter().map(|b| format!("{b:02x}")).collect())
}

/// Treść pliku `<raport>.sha256` w formacie narzędzi `sha256sum`.
pub fn sha256_line(data: &[u8], file_name: &str) -> Result<String> {
    Ok(format!("{} *{file_name}\n", sha256_hex(data)?))
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;
    use crate::{
        findings::{DecisionState, Severity},
        model::{Scan, ScanStatus},
    };

    fn finding(host: Uuid) -> Finding {
        Finding {
            rule: "telnet".into(),
            host,
            segment: Uuid::nil(),
            port: Some(("tcp".into(), 23)),
            severity: Severity::High,
            title: "Telnet".into(),
            evidence: "port 23 otwarty".into(),
            recommendation: "Wyłączyć Telnet".into(),
            nis2: vec![Nis2::H],
        }
    }

    #[test]
    fn sha256_matches_the_standard_vector() -> Result<()> {
        assert_eq!(
            sha256_hex(b"abc")?,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(sha256_line(b"abc", "r.zip")?.ends_with(" *r.zip\n"));
        Ok(())
    }

    #[test]
    fn bundle_holds_findings_decisions_and_the_disclaimer() -> Result<()> {
        let review = Review::new(Scan::new(1_700_000_000_000, ScanStatus::Complete), &[]);
        let host = Uuid::new_v4();
        let f = finding(host);
        let mut decisions = BTreeMap::new();
        decisions.insert(
            f.key(),
            Decision::new(DecisionState::Accepted, "do wymiany w Q3", "Jan", 1),
        );
        let mut actions = Actions::default();
        actions.add_from_finding(&f, 5);
        let names = BTreeMap::from([(host, "Panel =HMI".to_owned())]);
        let input = Input {
            site: "Zakład",
            operator: "Jan",
            visit: None,
            review: &review,
            findings: std::slice::from_ref(&f),
            decisions: &decisions,
            actions: &actions,
            names: &names,
            now: 1_700_000_100_000,
        };
        let zip = bundle(&input)?;
        let mut archive = zip::ZipArchive::new(Cursor::new(zip))?;
        let mut read = |name: &str| -> Result<String> {
            let mut text = String::new();
            archive.by_name(name)?.read_to_string(&mut text)?;
            Ok(text)
        };
        let csv = read("ustalenia.csv")?;
        assert!(csv.contains("Telnet") && csv.contains("ryzyko zaakceptowane"));
        assert!(read("plan-dzialan.csv")?.contains("Wyłączyć Telnet"));
        let json: serde_json::Value = serde_json::from_str(&read("przeglad.json")?)?;
        assert_eq!(json["v"], 1);
        assert_eq!(json["zastrzezenie"], DISCLAIMER);
        assert_eq!(json["ustalenia"][0]["nis2"], "h");
        // Zaakceptowane ryzyko nie liczy się do podsumowania otwartych ustaleń.
        assert!(
            json["podsumowanie"]
                .as_object()
                .is_some_and(|m| m.is_empty())
        );
        Ok(())
    }
}
