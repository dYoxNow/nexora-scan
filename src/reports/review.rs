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
    reports::{
        Page, Paper,
        offline::{ACCENT, INK, MUTED, RULE, encode},
        pages::{fit, width, wrap},
    },
    scan::separation::Matrix,
    segments::Segment,
    system::snmp_crypto::{Hash, digest},
    visits::Visit,
};

pub const DISCLAIMER: &str = "Raport dokumentuje stan techniczny w chwili badania i stanowi materiał dowodowy. Nie jest potwierdzeniem zgodności z UKSC/NIS2.";

pub struct Input<'a> {
    pub site: &'a str,
    pub operator: &'a str,
    pub visit: Option<&'a Visit>,
    pub review: &'a Review,
    pub findings: &'a [Finding],
    pub decisions: &'a BTreeMap<String, Decision>,
    pub actions: &'a Actions,
    pub names: &'a BTreeMap<Uuid, String>,
    pub segments: &'a [Segment],
    pub separation: &'a Matrix,
    /// Hosty widoczne w kilku segmentach naraz (C3): host → segmenty.
    pub bridges: &'a BTreeMap<Uuid, Vec<Uuid>>,
    pub now: i64,
}

fn segment_name(i: &Input<'_>, id: Uuid) -> String {
    crate::segments::name_of(i.segments, id)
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
        "segmenty": i.segments.iter().map(|s| json!({
            "nazwa": s.name,
            "rodzaj": s.kind.label_pl(),
            "vlan": s.vlan,
            "zakresy": s.ranges,
        })).collect::<Vec<_>>(),
        "separacja": i.separation.cells.iter().map(|c| json!({
            "z": segment_name(i, c.from),
            "do": segment_name(i, c.to),
            "wynik": c.verdict().label(),
            "sprawdzono": c.tested,
            "osiagniete": c.reached(),
            "czas": crate::domain::iso(c.at),
        })).collect::<Vec<_>>(),
        "mostki": i.bridges.iter().map(|(host, segs)| json!({
            "host": host_name(i, *host),
            "segmenty": segs.iter().map(|s| segment_name(i, *s)).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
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

/// Strony PDF raportu przeglądu: składane od góry, z łamaniem na kolejne strony.
struct Flow {
    pages: Vec<Page>,
    y: f32,
}

const LEFT: f32 = 40.;
const TEXT_W: f32 = 515.;
const BOTTOM: f32 = 790.;

impl Flow {
    fn new() -> Self {
        Self {
            pages: vec![Page::blank(Paper::Portrait, "Raport przeglądu")],
            y: 60.,
        }
    }

    fn page(&mut self) -> &mut Page {
        let last = self.pages.len() - 1;
        &mut self.pages[last]
    }

    fn room(&mut self, height: f32) {
        if self.y + height > BOTTOM {
            self.pages
                .push(Page::blank(Paper::Portrait, "Raport przeglądu"));
            self.y = 60.;
        }
    }

    fn para(&mut self, pt: f32, bold: bool, rgb: [u8; 3], indent: f32, text: &str) {
        for line in wrap(text, TEXT_W - indent, pt, bold) {
            self.room(pt * 1.4);
            self.y += pt * 1.4;
            let y = self.y;
            self.page().text([LEFT + indent, y], pt, bold, rgb, line);
        }
    }

    fn heading(&mut self, text: &str) {
        self.room(48.);
        self.y += 18.;
        self.para(13., true, INK, 0., text);
        self.y += 4.;
        let y = self.y;
        self.page()
            .line([LEFT, y], [LEFT + 28., y], 1.2, ACCENT, false);
        self.y += 4.;
    }

    fn gap(&mut self, h: f32) {
        self.y += h;
    }

    fn finish(mut self, site: &str, generated: &str) -> Vec<Page> {
        let count = self.pages.len();
        for (n, page) in self.pages.iter_mut().enumerate() {
            let y = 818.;
            page.line([LEFT, y - 12.], [LEFT + TEXT_W, y - 12.], 0.5, RULE, false);
            page.text(
                [LEFT, y],
                7.5,
                false,
                MUTED,
                fit(
                    &format!("Nexora Scan  ·  {site}  ·  {generated}"),
                    420.,
                    7.5,
                    false,
                ),
            );
            let num = format!("{} / {count}", n + 1);
            let w = width(&num, 7.5, false);
            page.text([LEFT + TEXT_W - w, y], 7.5, false, MUTED, num);
        }
        self.pages
    }
}

/// Raport przeglądu do czytania: podsumowanie, ustalenia, plan działań, segmenty, separacja.
pub fn pdf_pages(i: &Input<'_>) -> Vec<Page> {
    let mut f = Flow::new();
    let generated = crate::domain::iso(i.now);
    f.para(22., true, INK, 0., "Raport przeglądu");
    f.gap(4.);
    f.para(13., false, INK, 0., i.site);
    f.gap(6.);
    let mut facts = vec![
        format!("Przegląd: {}", crate::domain::iso(i.review.scan.started)),
        format!("Wygenerowano: {generated}"),
    ];
    if !i.operator.is_empty() {
        facts.push(format!("Wykonawca: {}", i.operator));
    }
    if let Some(v) = i.visit {
        facts.push(format!("Wizyta: {}", v.name));
        if !v.meta.client.is_empty() {
            facts.push(format!("Klient: {}", v.meta.client));
        }
        if !v.meta.order_no.is_empty() {
            facts.push(format!("Zlecenie: {}", v.meta.order_no));
        }
    }
    for fact in &facts {
        f.para(9.5, false, MUTED, 0., fact);
    }
    f.gap(10.);
    f.para(9.5, true, ACCENT, 0., DISCLAIMER);

    let open: Vec<&Finding> = i
        .findings
        .iter()
        .filter(|x| !i.decisions.contains_key(&x.key()))
        .collect();
    f.heading("Podsumowanie");
    let mut counts: BTreeMap<std::cmp::Reverse<crate::findings::Severity>, usize> = BTreeMap::new();
    for x in &open {
        *counts.entry(std::cmp::Reverse(x.severity)).or_default() += 1;
    }
    if counts.is_empty() {
        f.para(10., false, INK, 0., "Brak otwartych ustaleń.");
    }
    for (sev, n) in counts {
        f.para(10., false, INK, 0., &format!("{}: {n}", sev.0.label()));
    }
    let decided = i.findings.len() - open.len();
    if decided > 0 {
        f.para(
            9.,
            false,
            MUTED,
            0.,
            &format!("Ustalenia z decyzją (akceptacja ryzyka, fałszywy alarm): {decided}"),
        );
    }
    f.gap(6.);
    f.para(10., true, INK, 0., "Obszary NIS2 (art. 21 ust. 2)");
    for n in [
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
    ] {
        let count = open.iter().filter(|x| x.nis2.contains(&n)).count();
        if count > 0 {
            f.para(
                9.,
                false,
                INK,
                10.,
                &format!("{}) {}: {count}", n.letter(), n.label()),
            );
        }
    }

    f.heading("Ustalenia");
    let mut sorted: Vec<&Finding> = i.findings.iter().collect();
    sorted.sort_by_key(|x| std::cmp::Reverse(x.severity));
    if sorted.is_empty() {
        f.para(10., false, INK, 0., "Brak ustaleń.");
    }
    for x in sorted {
        f.room(60.);
        f.gap(6.);
        let host = host_name(i, x.host);
        let port = port_text(x);
        let place = [host.as_str(), port.as_str()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("  ·  ");
        f.para(7.5, true, ACCENT, 0., &x.severity.label().to_uppercase());
        f.para(10.5, true, INK, 0., &x.title);
        if !place.is_empty() {
            f.para(8.5, false, MUTED, 0., &place);
        }
        f.para(9., false, INK, 0., &format!("Dowód: {}", x.evidence));
        f.para(
            9.,
            false,
            INK,
            0.,
            &format!("Zalecenie: {}", x.recommendation),
        );
        if let Some(d) = i.decisions.get(&x.key()) {
            f.para(
                9.,
                false,
                MUTED,
                0.,
                &format!("Decyzja: {} ({}) {}", decision_text(Some(d)), d.by, d.note),
            );
        }
    }

    f.heading("Plan działań");
    if i.actions.items.is_empty() {
        f.para(10., false, INK, 0., "Plan działań jest pusty.");
    }
    for a in &i.actions.items {
        f.gap(4.);
        f.para(10., true, INK, 0., &a.title);
        let mut meta = vec![a.status.label().to_owned()];
        if let Some(h) = a.host {
            meta.push(host_name(i, h));
        }
        if !a.owner.is_empty() {
            meta.push(format!("odpowiada: {}", a.owner));
        }
        if !a.due.is_empty() {
            meta.push(format!("termin: {}", a.due));
        }
        if Actions::is_overdue(a, i.now) {
            meta.push("po terminie".into());
        }
        f.para(8.5, false, MUTED, 0., &meta.join("  ·  "));
        if !a.note.is_empty() {
            f.para(9., false, INK, 0., &a.note);
        }
    }

    if !i.segments.is_empty() {
        f.heading("Segmenty");
        for s in i.segments {
            let mut line = format!("{} ({})", s.name, s.kind.label_pl());
            if let Some(v) = s.vlan {
                line.push_str(&format!(", VLAN {v}"));
            }
            if !s.ranges.is_empty() {
                line.push_str(&format!(", {}", s.ranges.join(" ")));
            }
            f.para(9.5, false, INK, 0., &line);
        }
    }

    if !i.separation.cells.is_empty() {
        f.heading("Test separacji");
        for c in &i.separation.cells {
            f.gap(3.);
            f.para(
                10.,
                true,
                INK,
                0.,
                &format!(
                    "{} → {}: {}",
                    segment_name(i, c.from),
                    segment_name(i, c.to),
                    c.verdict().label()
                ),
            );
            let reached = c.reached();
            let detail = if reached.is_empty() {
                format!("Sprawdzone hosty: {}", c.tested)
            } else {
                format!(
                    "Sprawdzone hosty: {}. Osiągnięte: {}",
                    c.tested,
                    reached.join(", ")
                )
            };
            f.para(8.5, false, MUTED, 0., &detail);
        }
    }

    if !i.bridges.is_empty() {
        f.heading("Hosty w kilku segmentach");
        for (host, segs) in i.bridges {
            let names: Vec<String> = segs.iter().map(|s| segment_name(i, *s)).collect();
            let host = host_name(i, *host);
            let host = if host.is_empty() {
                "host bez nazwy".into()
            } else {
                host
            };
            f.para(
                9.5,
                false,
                INK,
                0.,
                &format!("{host}: {}", names.join(", ")),
            );
        }
    }
    f.finish(i.site, &generated)
}

fn segments_csv(i: &Input<'_>) -> Result<Vec<u8>> {
    let mut rows = vec![
        ["Segment", "Rodzaj", "VLAN", "Zakresy", "Otwarte ustalenia"]
            .map(String::from)
            .to_vec(),
    ];
    for s in i.segments {
        let open = i
            .findings
            .iter()
            .filter(|f| f.segment == s.id && !i.decisions.contains_key(&f.key()))
            .count();
        rows.push(vec![
            s.name.clone(),
            s.kind.label_pl().into(),
            s.vlan.map(|v| v.to_string()).unwrap_or_default(),
            s.ranges.join(" "),
            open.to_string(),
        ]);
    }
    encode(rows)
}

fn separation_csv(i: &Input<'_>) -> Result<Vec<u8>> {
    let mut rows = vec![
        [
            "Z segmentu",
            "Do segmentu",
            "Wynik",
            "Sprawdzone hosty",
            "Osiągnięte",
            "Czas testu",
        ]
        .map(String::from)
        .to_vec(),
    ];
    for c in &i.separation.cells {
        rows.push(vec![
            segment_name(i, c.from),
            segment_name(i, c.to),
            c.verdict().label().into(),
            c.tested.to_string(),
            c.reached().join(", "),
            crate::domain::iso(c.at),
        ]);
    }
    encode(rows)
}

/// Archiwum raportu: `raport.pdf`, `przeglad.json`, `ustalenia.csv`, `dzialania.csv`, `aktywa.csv`,
/// `segmenty.csv` i `separacja.csv`.
pub fn bundle(i: &Input<'_>) -> Result<Vec<u8>> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let files = [
        ("raport.pdf", crate::reports::pdf(&pdf_pages(i))?),
        ("przeglad.json", json(i)?),
        ("ustalenia.csv", findings_csv(i)?),
        ("dzialania.csv", actions_csv(i)?),
        ("aktywa.csv", assets_csv(i)?),
        ("segmenty.csv", segments_csv(i)?),
        ("separacja.csv", separation_csv(i)?),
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
        let segments = vec![Segment::new("OT hala", crate::segments::SegmentKind::Vlan)];
        let ot = segments[0].id;
        let separation = Matrix::new(vec![crate::scan::separation::Cell {
            from: Uuid::nil(),
            to: ot,
            tested: 2,
            reachable_icmp: vec!["10.0.0.5".into()],
            reachable_tcp: vec!["10.0.0.5:502".into()],
            at: 1_700_000_050_000,
        }]);
        let bridges = BTreeMap::new();
        let input = Input {
            site: "Zakład",
            operator: "Jan",
            visit: None,
            review: &review,
            findings: std::slice::from_ref(&f),
            decisions: &decisions,
            actions: &actions,
            names: &names,
            segments: &segments,
            separation: &separation,
            bridges: &bridges,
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
        assert!(read("dzialania.csv")?.contains("Wyłączyć Telnet"));
        assert!(read("segmenty.csv")?.contains("OT hala"));
        let sep = read("separacja.csv")?;
        assert!(sep.contains("OT hala") && sep.contains("otwarty") && sep.contains("10.0.0.5:502"));
        let json: serde_json::Value = serde_json::from_str(&read("przeglad.json")?)?;
        assert_eq!(json["v"], 1);
        assert_eq!(json["zastrzezenie"], DISCLAIMER);
        assert!(DISCLAIMER.contains("Nie jest potwierdzeniem zgodności z UKSC/NIS2."));
        assert_eq!(json["separacja"][0]["wynik"], "otwarty");
        let pages = pdf_pages(&input);
        assert!(
            pages
                .iter()
                .any(|p| p.contains("Nie jest potwierdzeniem zgodności"))
        );
        assert!(pages.iter().any(|p| p.contains("Wyłączyć Telnet")));
        assert!(pages.iter().any(|p| p.contains("OT hala")));
        let mut pdf = Vec::new();
        archive.by_name("raport.pdf")?.read_to_end(&mut pdf)?;
        assert!(pdf.starts_with(b"%PDF"));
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
