use super::*;
use crate::{
    classify::index,
    correlate::warnings,
    diff::values,
    domain::local,
    model::ObservationKey::{self, *},
    topology::offline::{confidence, relation},
};
use std::net::IpAddr;

const CHANGES: [&str; 5] = [
    "Nowy",
    "Zmieniony",
    "Zniknął",
    "Nie sprawdzono",
    "bez zmian",
];
const EMPTY_FIELDS: [&str; 6] = [
    "Nazwa",
    "Model",
    "Firmware",
    "Rola",
    "Lokalizacja",
    "Notatka",
];

#[derive(Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub(super) struct Conditions {
    text: String,
    changes: [bool; 5],
    ports: String,
    all: bool,
    service: String,
    vendor: String,
    empty: [Option<bool>; 6],
    subnet: String,
    random: Option<bool>,
    current: Option<bool>,
    ot: bool,
    /// Porty, których host nie może mieć otwartych.
    exclude: String,
    /// Host ma otwarty port bez ustalonej usługi.
    unknown: Option<bool>,
    /// Host ma jakikolwiek otwarty port.
    listening: Option<bool>,
    /// Rodzaj urządzenia (etykieta klasy).
    class: String,
    /// Segment (identyfikator i nazwa do etykiety filtra).
    pub(super) segment: Option<(Uuid, String)>,
    /// Brakujące dane rejestru zasobów (D1): `Some(true)` – hosty z brakami.
    register: Option<bool>,
    /// Pola rejestru wymagane w szablonie projektu; ustawiane z projektu, nie zapisywane.
    #[serde(skip)]
    pub(super) required: Vec<String>,
}

/// Pola rejestru sprawdzane, gdy projekt nie ma szablonu albo szablon ich nie wymienia.
pub(super) const DEFAULT_REQUIRED: [&str; 2] = ["owner", "criticality"];

enum Subnet {
    Cidr(ipnet::IpNet),
    Range(IpAddr, IpAddr),
}
impl Subnet {
    fn parse(s: &str) -> Result<Self> {
        if let Ok(net) = s.trim().parse() {
            return Ok(Self::Cidr(net));
        }
        let (a, b) = s
            .split_once(['-', '–'])
            .context("Podaj CIDR lub zakres od–do.")?;
        let a = a.trim().parse::<IpAddr>()?;
        let b = b.trim().parse::<IpAddr>()?;
        ensure!(
            a.is_ipv4() == b.is_ipv4() && a <= b,
            "Błędny zakres adresów."
        );
        Ok(Self::Range(a, b))
    }
    fn contains(&self, ip: &IpAddr) -> bool {
        match self {
            Self::Cidr(net) => net.contains(ip),
            Self::Range(a, b) => a <= ip && ip <= b,
        }
    }
}

impl Conditions {
    fn predicate(&self) -> Result<impl Fn(&Row) -> bool + '_> {
        let q = self.text.trim().to_lowercase();
        let subnet = (!self.subnet.trim().is_empty())
            .then(|| Subnet::parse(&self.subnet))
            .transpose()
            .map_err(|_| anyhow::anyhow!("Podaj podsieć CIDR lub zakres od–do."))?;
        let ports = scan::parse_ports(&self.ports)?;
        ensure!(
            self.ports.trim().is_empty() || !ports.is_empty(),
            "Podaj numery portów."
        );
        let exclude = scan::parse_ports(&self.exclude)?;
        ensure!(
            self.exclude.trim().is_empty() || !exclude.is_empty(),
            "Podaj numery portów do wykluczenia."
        );
        let required: Vec<&str> = if self.required.is_empty() {
            DEFAULT_REQUIRED.to_vec()
        } else {
            self.required.iter().map(String::as_str).collect()
        };
        Ok(move |r: &Row| {
            let fields = [
                &r.fields[5],
                &r.fields[7],
                &r.fields[9],
                &r.h.role,
                &r.h.location,
                &r.h.note,
            ];
            r.search.contains(&q)
                && (!self.changes.contains(&true) || self.changes[r.change])
                && (ports.is_empty()
                    || if self.all {
                        ports.iter().all(|p| r.open.contains(p))
                    } else {
                        ports.iter().any(|p| r.open.contains(p))
                    })
                && (self.service.is_empty() || r.services.contains(&self.service))
                && (self.vendor.is_empty() || self.vendor == r.fields[3])
                && self
                    .empty
                    .iter()
                    .zip(fields)
                    .all(|(empty, v)| empty.is_none_or(|b| b == v.trim().is_empty()))
                && subnet
                    .as_ref()
                    .is_none_or(|s| r.ips.iter().any(|ip| s.contains(ip)))
                && self.random.is_none_or(|b| r.random == Some(b))
                && self.current.is_none_or(|b| b == !matches!(r.change, 2 | 3))
                && (!self.ot || r.ot)
                && !exclude.iter().any(|p| r.open.contains(p))
                && self.unknown.is_none_or(|b| b == r.unknown)
                && self.listening.is_none_or(|b| b == !r.open.is_empty())
                && (self.class.is_empty() || self.class == r.fields[4])
                && self.segment.as_ref().is_none_or(|(id, _)| *id == r.segment)
                && self
                    .register
                    .is_none_or(|b| b == !r.h.asset.missing(&required).is_empty())
        })
    }

    fn tags(&self) -> Vec<(usize, String)> {
        let mut list = Vec::new();
        if !self.text.is_empty() {
            list.push((0, format!("Tekst: {}", self.text)));
        }
        let selected = CHANGES
            .iter()
            .zip(self.changes)
            .filter_map(|(&s, b)| b.then_some(s))
            .collect::<Vec<_>>();
        if !selected.is_empty() {
            list.push((1, selected.join(", ")));
        }
        if !self.ports.is_empty() {
            list.push((
                2,
                format!(
                    "{}: {}",
                    if self.all {
                        "Wszystkie porty"
                    } else {
                        "Dowolny port"
                    },
                    self.ports
                ),
            ));
        }
        for (i, key, value) in [
            (3, "Usługa", &self.service),
            (4, "Producent", &self.vendor),
            (5, "Podsieć", &self.subnet),
        ] {
            if !value.is_empty() {
                list.push((i, format!("{key}: {value}")));
            }
        }
        if let Some(b) = self.random {
            list.push((6, format!("MAC losowy: {}", if b { "tak" } else { "nie" })));
        }
        if let Some(b) = self.current {
            list.push((
                7,
                if b {
                    "Bieżący przegląd"
                } else {
                    "Tylko w starszych"
                }
                .into(),
            ));
        }
        if self.ot {
            list.push((8, "Porty i usługi OT".into()));
        }
        for (i, v) in self.empty.iter().enumerate() {
            if let Some(empty) = v {
                list.push((
                    9 + i,
                    format!(
                        "{}: {}",
                        EMPTY_FIELDS[i],
                        if *empty { "puste" } else { "niepuste" }
                    ),
                ));
            }
        }
        if !self.exclude.is_empty() {
            list.push((15, format!("Bez portów: {}", self.exclude)));
        }
        if let Some(b) = self.unknown {
            list.push((
                16,
                if b {
                    "Usługa nieustalona"
                } else {
                    "Usługi ustalone"
                }
                .into(),
            ));
        }
        if let Some(b) = self.listening {
            list.push((
                17,
                if b {
                    "Ma otwarte porty"
                } else {
                    "Bez otwartych portów"
                }
                .into(),
            ));
        }
        if !self.class.is_empty() {
            list.push((18, format!("Rodzaj: {}", self.class)));
        }
        if let Some((_, name)) = &self.segment {
            list.push((19, format!("Segment: {name}")));
        }
        if let Some(b) = self.register {
            list.push((
                20,
                if b {
                    "Brakujące dane rejestru"
                } else {
                    "Rejestr kompletny"
                }
                .into(),
            ));
        }
        list
    }
    fn remove(&mut self, i: usize) {
        match i {
            0 => self.text.clear(),
            1 => self.changes = [false; 5],
            2 => {
                self.ports.clear();
                self.all = false;
            }
            3 => self.service.clear(),
            4 => self.vendor.clear(),
            5 => self.subnet.clear(),
            6 => self.random = None,
            7 => self.current = None,
            8 => self.ot = false,
            9..=14 => self.empty[i - 9] = None,
            15 => self.exclude.clear(),
            16 => self.unknown = None,
            17 => self.listening = None,
            18 => self.class.clear(),
            19 => self.segment = None,
            _ => self.register = None,
        }
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct SavedFilter {
    name: String,
    conditions: Conditions,
}

#[derive(Default)]
pub(super) struct Filters {
    active: Conditions,
    selected: String,
    saved: Vec<SavedFilter>,
    pub(super) panel: bool,
    naming: Option<(Option<usize>, String)>,
}

impl Filters {
    /// Pokaż tylko hosty z danego segmentu (z widoku Strefy).
    pub fn only_segment(&mut self, id: Uuid, name: String) {
        self.active.segment = Some((id, name));
    }
    /// Pokaż hosty z brakami w rejestrze zasobów (z podsumowania przeglądu).
    pub fn only_missing_register(&mut self) {
        self.active.register = Some(true);
    }
    pub fn set_required(&mut self, fields: &[String]) {
        if self.active.required != fields {
            self.active.required = fields.to_vec();
        }
    }
    pub fn clear(&mut self) {
        self.active = Conditions::default();
        self.selected.clear();
    }
    pub fn json(&self) -> Result<String> {
        Ok(serde_json::to_string(&self.saved)?)
    }
    pub fn restore(&mut self, data: &str) {
        *self = Self {
            saved: serde_json::from_str(data).unwrap_or_default(),
            ..Default::default()
        };
    }
    pub fn export_label(&self) -> &str {
        if !self.selected.is_empty() {
            &self.selected
        } else if self.active.tags().is_empty() {
            "Wszystkie"
        } else {
            "Własny"
        }
    }
}

/// Szerokość kolumny etykiet i pól w panelu filtrów.
const FILTER_LABEL: f32 = 104.;
const FILTER_FIELD: f32 = 220.;

fn filter_label(p: &Palette, ui: &mut Ui, label: &str) {
    ui.allocate_ui_with_layout(
        vec2(FILTER_LABEL, theme::FIELD_H),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_size(vec2(FILTER_LABEL, theme::FIELD_H));
            ui.add(egui::Label::new(Text::new(label).color(p.muted)).truncate());
        },
    );
}

/// Wiersz siatki: etykieta i lista Dowolne / tak / nie.
// A filter's drop-down may extend beyond the clipped panel.
fn filter_popup(ui: &Ui) {
    if ui.input(|i| i.pointer.any_click()) && ui.ui_contains_pointer() {
        ui.data_mut(|d| d.insert_temp(egui::Id::unique("filter-popup-click"), true));
    }
}

fn option(p: &Palette, ui: &mut Ui, label: &str, value: &mut Option<bool>, yes: &str, no: &str) {
    filter_label(p, ui, label);
    egui::ComboBox::from_id_salt(label)
        .width(FILTER_FIELD)
        .selected_text(match value {
            Some(true) => yes,
            Some(false) => no,
            None => "Dowolne",
        })
        .show_ui(ui, |ui| {
            for (v, title) in [(None, "Dowolne"), (Some(true), yes), (Some(false), no)] {
                ui.selectable_value(value, v, title);
            }
            filter_popup(ui);
        });
    ui.end_row();
}

/// Wiersz siatki: etykieta i lista wartości występujących w przeglądzie.
fn choice(p: &Palette, ui: &mut Ui, label: &str, value: &mut String, choices: BTreeSet<&String>) {
    filter_label(p, ui, label);
    egui::ComboBox::from_id_salt(label)
        .width(FILTER_FIELD)
        .selected_text(if value.is_empty() {
            "Dowolne"
        } else {
            value.as_str()
        })
        .show_ui(ui, |ui| {
            ui.selectable_value(value, String::new(), "Dowolne");
            for c in choices {
                ui.selectable_value(value, c.clone(), c);
            }
            filter_popup(ui);
        });
    ui.end_row();
}

fn filter_text<'a>(s: &'a mut String, hint: &'static str) -> egui::TextEdit<'a> {
    egui::TextEdit::singleline(s)
        .margin(Margin::symmetric(8, 0))
        .align(egui::Align2::LEFT_CENTER)
        .min_size(vec2(0., theme::FIELD_H))
        .desired_width(200.)
        .hint_text(hint)
}

pub(super) struct Row {
    open: BTreeSet<u16>,
    ips: BTreeSet<IpAddr>,
    random: Option<bool>,
    services: BTreeSet<String>,
    ot: bool,
    unknown: bool,
    pub segment: Uuid,
    pub h: Host,
    pub address: Option<IpAddr>,
    /// 0 stan, 1 IP, 2 MAC, 3 producent, 4 rodzaj, 5 nazwa, 6 usługi, 7 model, 8 widziany,
    /// 9 firmware, 10 system, 11 VLAN, 12 czas odpowiedzi, 13 krytyczność, 14 właściciel,
    /// 15 koniec wsparcia, 16 segment, 17 liczba ustaleń (16 i 17 uzupełnia `App::refresh`).
    pub fields: [String; FIELDS],
    pub search: String,
    export: Vec<String>,
    pub change: usize,
    pub tooltip: String,
}
/// Keep actual conflicts and separate networks visible. Only suppress a
/// historical row when all its addresses already have a current occupant.
pub(super) fn append_history(
    current: &mut Vec<Row>,
    history: Vec<Row>,
    mut occupied: BTreeSet<(Uuid, IpAddr)>,
) {
    if history.is_empty() {
        return;
    }
    occupied.extend(
        current
            .iter()
            .flat_map(|row| row.ips.iter().map(move |ip| (row.segment, *ip))),
    );
    current.extend(history.into_iter().filter(|row| {
        row.ips.is_empty()
            || row
                .ips
                .iter()
                .any(|ip| !occupied.contains(&(row.segment, *ip)))
    }));
}

pub(super) fn rows(r: &Review, d: &Changes) -> Vec<Row> {
    let lookup = index(&r.scan);
    let alerts = warnings(&r.scan);
    let mut result = Vec::new();
    for h in &r.hosts {
        let e = &lookup[&h.id];
        let ips = h
            .manual(Ip)
            .into_iter()
            .chain(e.values(Ip).filter(|_| h.manual(Ip).is_none()))
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .collect::<BTreeSet<_>>();
        let mut ip = ips.first().map(ToString::to_string).unwrap_or_default();
        if ips.len() > 1 {
            ip.push_str(&format!(" +{}", ips.len() - 1));
        }
        if let Some(value) = h.manual(Ip) {
            ip = value.into();
        }
        let mut status = d.status(h.id).to_string();
        if d.possible.contains_key(&h.id) {
            status.push_str(" · możliwa wymiana");
        }
        let mut flags = alerts[&h.id].join(", ");
        if !flags.is_empty() {
            if !status.is_empty() {
                status.push_str(" · ");
            }
            status.push_str(&flags);
        }
        let name = if h.label.is_empty() {
            values(e, Name)
        } else {
            h.label.clone()
        };
        let ports = e
            .services
            .iter()
            .filter(|s| s.state == crate::model::PortState::Open)
            .map(|s| format!("{} {}", s.port, s.name))
            .collect::<Vec<_>>();
        let mut services = ports
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join(" · ");
        if ports.len() > 2 {
            services.push_str(&format!(" +{}", ports.len() - 2));
        }
        let time = local(h.last_seen);
        let last = if time.get(..10) == local(crate::domain::now()).get(..10) {
            time.get(11..16)
        } else {
            time.get(..10)
        }
        .unwrap_or("—")
        .to_string();
        let fields = [
            status,
            ip,
            shown(h, e, Mac),
            shown(h, e, Vendor),
            h.category.label().to_owned(),
            name,
            services,
            shown(h, e, Model),
            last,
            shown(h, e, Firmware),
            shown(h, e, Os),
            values(e, ObservationKey::Vlan),
            e.values(ObservationKey::Rtt)
                .next()
                .map(|v| format!("{v} ms"))
                .unwrap_or_default(),
            if h.asset.criticality == crate::model::Criticality::None {
                String::new()
            } else {
                h.asset.criticality.label().to_owned()
            },
            h.asset.owner.clone(),
            h.asset.eol.clone(),
            String::new(),
            String::new(),
        ];
        let source = if h.label.is_empty() {
            e.observations
                .iter()
                .find(|o| o.key == Name)
                .map(|o| source_label(o.source).to_owned())
                .unwrap_or_default()
        } else {
            "Opis ręczny".into()
        };
        let search = format!(
            "{} {} {}",
            format_args!(
                "{} {} {} {} {}",
                fields.join(" "),
                h.role,
                h.location,
                h.note,
                h.details.values().cloned().collect::<Vec<_>>().join(" ")
            ),
            shown(h, e, Ip),
            e.services
                .iter()
                .map(|s| format!("{} {} {}", s.proto, s.port, s.name))
                .collect::<Vec<_>>()
                .join(" ")
        )
        .to_lowercase();
        flags.push_str(&format!(
            "\n{} · {}\n{} · {}\n{}\n{}",
            shown(h, e, Ip),
            fields[2],
            fields[5],
            source,
            fields[3],
            fields[0]
        ));
        flags.push_str(&format!("\nKategoria · {}", fields[4]));
        let export = reports::offline::host_row(
            h,
            e,
            r.scan.started,
            d.status(h.id),
            &alerts[&h.id].join(", "),
        );
        let open = e
            .services
            .iter()
            .filter(|s| s.state == crate::model::PortState::Open)
            .map(|s| s.port)
            .collect::<BTreeSet<_>>();
        let services = e
            .services
            .iter()
            .filter(|s| !s.name.is_empty())
            .map(|s| s.name.clone())
            .collect::<BTreeSet<_>>();
        let ot = open.iter().copied().any(crate::scan::service::ot_port)
            || services.iter().any(|name| {
                crate::scan::catalog::CATALOG.class_of(name) == Some(crate::model::HostClass::Ot)
            });
        let unknown = e
            .services
            .iter()
            .any(|s| s.state == crate::model::PortState::Open && s.name.is_empty());
        let random = h
            .manual(Mac)
            .into_iter()
            .chain(e.values(Mac).filter(|_| h.manual(Mac).is_none()))
            .filter_map(crate::scan::oui::mac)
            .map(|mac| mac[0] & 2 != 0)
            .max();
        result.push(Row {
            open,
            services,
            random,
            ot,
            unknown,
            export,
            segment: crate::visits::host_segment(r, h.id),
            h: h.clone(),
            address: ips.first().copied(),
            ips,
            fields,
            change: ["Nowy", "Zmieniony", "Zniknął", "Nie sprawdzono"]
                .iter()
                .position(|v| *v == d.status(h.id))
                .unwrap_or(4),
            search,
            tooltip: flags.trim().into(),
        });
    }
    result
}

pub(super) fn source_label(s: crate::model::Source) -> &'static str {
    use crate::model::Source as S;
    match s {
        S::Windows => "tablica ARP Windows",
        S::Arp => "ARP",
        S::Icmp => "ICMP",
        S::Tcp => "TCP",
        S::Snmp => "SNMP",
        S::Lldp => "LLDP",
        S::Cdp => "CDP",
        S::Dhcp => "DHCP",
        S::Mdns => "mDNS",
        S::Ssdp => "SSDP",
        S::Netbios => "NetBIOS",
        S::Http => "HTTP",
        S::Onvif => "ONVIF",
        S::Capture => "zapis ruchu",
        S::Table => "tabela z przełącznika",
        S::LegacyXml => "import 1.x",
        S::LegacyAsset => "rejestr 1.x",
        S::Oui => "rejestr IEEE",
        S::OtCheck => "ręczne sprawdzenie OT",
        #[allow(unreachable_patterns)]
        _ => "inne",
    }
}

pub(super) const FIELDS: usize = 18;

/// Kolumny do wyboru: tytuł, pole wiersza, domyślna szerokość. Pierwsze pięć to układ domyślny.
pub(super) const CATALOG: [(&str, usize, f32); 15] = [
    ("IP", 1, 150.),
    ("MAC", 2, 150.),
    ("Nazwa", 5, 150.),
    ("Producent", 3, 130.),
    ("Model", 7, 130.),
    ("Segment", 16, 130.),
    ("VLAN", 11, 90.),
    ("System", 10, 130.),
    ("Czas odp.", 12, 90.),
    ("Ustalenia", 17, 90.),
    ("Krytyczność", 13, 110.),
    ("Właściciel", 14, 130.),
    ("Koniec wsparcia", 15, 120.),
    ("Widziany", 8, 100.),
    ("Rodzaj", 4, 120.),
];

const ACTION_WIDTH: f32 = 94.;
const DEFAULT_COLUMNS: [usize; 5] = [0, 1, 2, 3, 4];

/// Najmniejsza szerokość kolumny listy hostów.
pub(super) const MIN_COLUMN: f32 = 72.;

/// Szerokości kolumn dopasowane do szerokości tabeli: proporcje z ustawień,
/// suma równa `avail`, żadna kolumna węższa niż [`MIN_COLUMN`]. Gdy okno jest
/// węższe niż suma minimów, tabela przewija się w poziomie.
pub(super) fn fit_columns(widths: [f32; 5], avail: f32) -> [f32; 5] {
    let wanted = widths.map(|w| w.max(MIN_COLUMN));
    if avail <= MIN_COLUMN * 5. {
        return [MIN_COLUMN; 5];
    }
    let mut out = wanted;
    let mut fixed = [false; 5];
    loop {
        let free = avail - MIN_COLUMN * fixed.iter().filter(|f| **f).count() as f32;
        let flexible = (0..5)
            .filter(|i| !fixed[*i])
            .map(|i| wanted[i])
            .sum::<f32>();
        let mut again = false;
        for i in 0..5 {
            if fixed[i] {
                continue;
            }
            out[i] = wanted[i] * free / flexible;
            if out[i] < MIN_COLUMN {
                out[i] = MIN_COLUMN;
                fixed[i] = true;
                again = true;
            }
        }
        if !again {
            return out;
        }
    }
}

pub(super) struct TableState {
    pub(super) removal: Option<(Uuid, Uuid, String)>,
    pub widths: [f32; 5],
    /// Wybrane kolumny (indeksy w `CATALOG`), zapisywane w ustawieniach jako `columns3`.
    pub columns: [usize; 5],
    pub selected: Option<Uuid>,
    pub panel: bool,
    pub tab: usize,
    focus: Option<Uuid>,
    order: usize,
    descending: bool,
    pub rendered: usize,
}
impl Default for TableState {
    fn default() -> Self {
        Self {
            removal: None,
            widths: DEFAULT_COLUMNS.map(|c| CATALOG[c].2),
            columns: DEFAULT_COLUMNS,
            selected: None,
            panel: false,
            tab: 0,
            focus: None,
            order: 0,
            descending: false,
            rendered: 0,
        }
    }
}
impl TableState {
    pub fn collapse(&mut self) {
        self.selected = None;
        self.panel = false;
        self.tab = 0;
        self.focus = None;
    }
    pub fn focus(&mut self, id: Uuid) {
        self.selected = Some(id);
        self.panel = true;
        self.focus = Some(id);
    }
    pub fn column(&self, slot: usize) -> (&'static str, usize, f32) {
        CATALOG[self.columns[slot].min(CATALOG.len() - 1)]
    }

    /// Ustawia kolumnę w miejscu `slot`; gdy była już widoczna gdzie indziej, zamienia miejsca.
    pub fn set_column(&mut self, slot: usize, column: usize) {
        if column >= CATALOG.len() || slot >= self.columns.len() {
            return;
        }
        if let Some(other) = self.columns.iter().position(|c| *c == column) {
            self.columns.swap(slot, other);
            self.widths.swap(slot, other);
        } else {
            self.columns[slot] = column;
            self.widths[slot] = CATALOG[column].2;
        }
    }

    pub fn reset_columns(&mut self) {
        self.columns = DEFAULT_COLUMNS;
        self.widths = DEFAULT_COLUMNS.map(|c| CATALOG[c].2);
    }

    pub fn sort(&self, rows: &mut [Row]) {
        let field = self.column(self.order).1;
        match field {
            1 => rows.sort_by_key(|r| (r.address, r.h.id)),
            _ => rows.sort_by_cached_key(|r| (r.fields[field].to_lowercase(), r.address, r.h.id)),
        }
        if self.descending {
            rows.reverse();
        }
    }

    fn header(&mut self, ui: &mut Ui, p: Palette, widths: [f32; 5]) -> bool {
        let (rect, _) = ui.allocate_exact_size(
            vec2(widths.iter().sum::<f32>() + ACTION_WIDTH, 38.),
            egui::Sense::hover(),
        );
        ui.painter().rect_filled(rect, 6., p.raised);
        let right = rect.right().min(ui.clip_rect().right());
        let original = ui.clip_rect();
        let mut data_clip = original;
        data_clip.max.x = right - ACTION_WIDTH;
        ui.set_clip_rect(data_clip);
        let mut x = rect.left();
        let mut changed = false;
        for i in 0..self.columns.len() {
            let title = self.column(i).0;
            let area = egui::Rect::from_min_size(
                egui::pos2(x, rect.top()),
                vec2(widths[i], rect.height()),
            );
            x += widths[i];
            let sort = ui
                .interact(
                    area.shrink2(vec2(5., 0.)),
                    ui.scope_id().with(("sort", i)),
                    egui::Sense::click(),
                )
                .on_hover_cursor(egui::CursorIcon::PointingHand);
            if sort.clicked() {
                self.descending = self.order == i && !self.descending;
                self.order = i;
                changed = true;
            }
            sort.context_menu(|ui| {
                ui.label(Text::new("Kolumna").font(bold(theme::UI_TEXT)));
                for (c, (name, _, _)) in CATALOG.iter().enumerate() {
                    if ui.selectable_label(self.columns[i] == c, *name).clicked() {
                        self.set_column(i, c);
                        changed = true;
                        ui.close();
                    }
                }
                ui.separator();
                if ui.button("Przywróć domyślne kolumny").clicked() {
                    self.reset_columns();
                    changed = true;
                    ui.close();
                }
            });
            let arrow = if self.order != i {
                ""
            } else if self.descending {
                " ↓"
            } else {
                " ↑"
            };
            cell(
                ui,
                area,
                &format!("{}{arrow}", crate::i18n::tr(title)),
                bold(theme::UI_TEXT),
                if self.order == i { p.accent2 } else { p.text },
            );
            if i + 1 == self.columns.len() {
                continue;
            }
            let handle =
                egui::Rect::from_center_size(area.right_center() - vec2(2., 0.), vec2(8., 34.));
            let grip = ui
                .interact(
                    handle,
                    ui.scope_id().with(("width", i)),
                    egui::Sense::click_and_drag(),
                )
                .on_hover_cursor(egui::CursorIcon::ResizeHorizontal)
                .on_hover_text(
                    "Przeciągnij krawędź lub kliknij dwukrotnie, aby przywrócić szerokości.",
                );
            ui.painter().vline(
                handle.center().x,
                handle.shrink(5.).y_range(),
                Stroke::new(1.5, if grip.hovered() { p.accent } else { p.border }),
            );
            let step = keyboard_motion(&grip).x;
            if step != 0. {
                self.widths[i] = (widths[i] + step).clamp(MIN_COLUMN, 4096.);
            } else if grip.double_clicked()
                || grip.has_focus() && ui.input(|i| i.key_pressed(Key::Enter))
            {
                self.widths = self.columns.map(|c| CATALOG[c].2);
            } else if grip.dragged() {
                // Kolumna rośnie kosztem sąsiedniej, więc tabela nie wychodzi poza okno.
                let d = grip
                    .drag_delta()
                    .x
                    .clamp(MIN_COLUMN - widths[i], widths[i + 1] - MIN_COLUMN);
                self.widths = widths;
                self.widths[i] += d;
                self.widths[i + 1] -= d;
            }
        }
        ui.set_clip_rect(original);
        ui.painter().text(
            egui::pos2(right - ACTION_WIDTH / 2., rect.center().y),
            egui::Align2::CENTER_CENTER,
            "Akcje",
            bold(theme::UI_TEXT),
            p.muted,
        );
        changed
    }
}

/// Akcje wykonywane po narysowaniu panelu hosta.
#[derive(Default)]
struct CardActions {
    remove: bool,
    tab: usize,
    save: bool,
    full: Option<IpAddr>,

    map: Option<Uuid>,
    /// Klucz ustalenia do otwarcia w audycie przeglądu (C1).
    audit: Option<String>,
}

fn port_groups<'a>(
    services: &[&'a crate::model::Service],
) -> Vec<(&'static str, Vec<&'a crate::model::Service>)> {
    use crate::model::PortState::*;
    [
        (Open, "Otwarte"),
        (OpenOrFiltered, "Otwarte lub filtrowane"),
        (Filtered, "Filtrowane"),
        (Closed, "Zamknięte"),
    ]
    .into_iter()
    .filter_map(|(state, label)| {
        let mut list = services
            .iter()
            .copied()
            .filter(|s| s.state == state)
            .collect::<Vec<_>>();
        list.sort_by_key(|s| (s.port, &s.proto));
        (!list.is_empty()).then_some((label, list))
    })
    .collect()
}

pub(super) fn shown(h: &Host, e: &crate::classify::Evidence<'_>, key: ObservationKey) -> String {
    h.manual(key)
        .map(str::to_owned)
        .unwrap_or_else(|| values(e, key))
}

/// Jedna linia na rodzaj danych: wszystkie źródła razem i najnowszy czas.
pub(super) fn provenance(
    scan: &crate::model::Scan,
    id: Uuid,
) -> Vec<(crate::model::ObservationKey, Vec<&'static str>, i64)> {
    let mut out: Vec<(crate::model::ObservationKey, Vec<&'static str>, i64)> = Vec::new();
    for o in scan.observations.iter().filter(|o| o.host_id == id) {
        let label = source_label(o.source);
        match out.iter_mut().find(|(k, _, _)| *k == o.key) {
            Some((_, sources, at)) => {
                if !sources.contains(&label) {
                    sources.push(label);
                }
                *at = (*at).max(o.at);
            }
            None => out.push((o.key, vec![label], o.at)),
        }
    }
    out
}

/// Podsieci hosta znane z pewnego źródła, z opisem pochodzenia.
pub(super) fn located(
    e: &crate::classify::Evidence<'_>,
    r: &Review,
    cards: &[crate::domain::Adapter],
) -> Vec<(ipnet::IpNet, &'static str)> {
    let ips = e
        .values(crate::model::ObservationKey::Ip)
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect::<BTreeSet<_>>();
    let mut out = Vec::new();
    for net in e
        .values(crate::model::ObservationKey::Prefix)
        .filter_map(|s| s.parse::<ipnet::IpNet>().ok())
    {
        if ips.iter().any(|ip| net.contains(ip)) && !out.iter().any(|(n, _)| *n == net) {
            out.push((net, "maska z urządzenia lub tablic"));
        }
    }
    if out.is_empty()
        && let Some(card) = cards.iter().find(|c| c.guid == r.scan.iface_guid)
    {
        for net in crate::scan::plan::card_prefixes(card) {
            let net = ipnet::IpNet::V4(net.trunc());
            if ips.iter().any(|ip| net.contains(ip)) {
                out.push((net, "podsieć karty skanującej"));
            }
        }
    }
    out
}

fn cell(ui: &Ui, rect: egui::Rect, text: &str, font: FontId, color: C) {
    let p = ui
        .painter()
        .with_clip_rect(rect.shrink2(vec2(4., 0.)).intersect(ui.clip_rect()));
    p.text(
        rect.left_center() + vec2(10., 0.),
        egui::Align2::LEFT_CENTER,
        text,
        font,
        color,
    );
}

impl App {
    fn visible(&self) -> Vec<usize> {
        let Ok(test) = self.filters.active.predicate() else {
            return vec![];
        };
        self.rows
            .iter()
            .enumerate()
            .filter(|(_, r)| test(r))
            .map(|(i, _)| i)
            .collect::<Vec<_>>()
    }

    pub(super) fn csv(&mut self) -> Result<()> {
        let _ = self.filters.active.predicate()?;
        let header = reports::offline::HOST_COLUMNS.map(str::to_string).to_vec();
        let bytes = reports::offline::encode(
            std::iter::once(header).chain(
                self.visible()
                    .into_iter()
                    .map(|i| self.rows[i].export.clone()),
            ),
        )?;
        let name = self.export_name("Hosts");
        self.export(&name, "csv", &bytes)
    }

    /// Widok „Sieć”: lista hostów połączona z podsieciami (L3) i połączeniami przełączników (L2).
    pub(super) fn network(&mut self, ui: &mut Ui) {
        let p = self.p;
        let required = self
            .project
            .template
            .as_ref()
            .map(|t| t.required_asset_fields.clone())
            .unwrap_or_default();
        self.filters.set_required(&required);
        let width = ui.available_width();
        ui.spacing_mut().item_spacing.y = 4.;
        ui.horizontal(|ui| {
            theme::segmented(
                &p,
                ui,
                &mut self.view,
                &[
                    (View::L3, "Lista hostów"),
                    (View::L2, "Mapa"),
                    (View::Zones, "Strefy"),
                ],
                if width < 440. { 260. } else { 320. },
            );

            ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                if self.view == View::L3
                    && ui
                        .add_enabled(
                            self.can_export(),
                            ghost(&p, if width < 440. { "CSV" } else { "Eksport CSV" }),
                        )
                        .on_hover_text("Ctrl+E · tylko widoczne wiersze")
                        .on_disabled_hover_text("Najpierw zapisz projekt na dysku (Ctrl+S).")
                        .clicked()
                {
                    self.action(Self::csv);
                }
            });
        });
        let r = &self.project.reviews[self.current];
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().interact_size.y = 20.;
            ui.label(
                Text::new(local(r.scan.started))
                    .color(p.muted)
                    .size(theme::UI_TEXT),
            );
            for (n, title, color) in [
                (r.hosts.len(), "Obecne", p.text),
                (self.delta.added.len(), "Nowe", p.good),
                (self.delta.changed.len(), "Zmienione", p.warn),
                (self.delta.missing.len(), "Brakujące", p.bad),
            ] {
                ui.label(Text::new("·").color(p.muted));
                ui.add(
                    egui::Label::new(
                        Text::new(format!("{title}  {n}"))
                            .size(theme::UI_TEXT)
                            .color(if n == 0 { p.muted } else { color }),
                    )
                    .extend(),
                );
            }
            ui.label(
                Text::new(format!("·   {}", r.scan.profile))
                    .size(theme::UI_TEXT)
                    .color(p.muted),
            );
        });
        ui.separator();
        if self.view == View::L3 {
            self.filters(ui);
            ui.add_space(3.);
        }
        match self.view {
            View::L3 => self.table(ui),
            View::L2 => {
                self.filters.panel = false;
                self.l2(ui);
            }
            View::Zones => {
                self.filters.panel = false;
                self.zones_view(ui);
            }
        }
    }

    fn filter_panel(&mut self, ui: &mut Ui) -> egui::Response {
        let f = &mut self.filters.active;
        let p = self.p;
        let rows = &self.rows;
        card(&p)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                caption(&p, ui, "Zmiana");
                ui.horizontal_wrapped(|ui| {
                    for (on, label) in f.changes.iter_mut().zip(CHANGES) {
                        ui.checkbox(on, label);
                    }
                    ui.add_space(12.);
                    ui.checkbox(&mut f.ot, "Porty i usługi OT");
                });
                ui.add_space(8.);
                let grid = |ui: &mut Ui, id: &str, body: &mut dyn FnMut(&mut Ui)| {
                    egui::Grid::new(id)
                        .num_columns(2)
                        .spacing([8., 6.])
                        .show(ui, |ui| body(ui));
                };
                let wide = ui.available_width() >= 2. * (FILTER_LABEL + FILTER_FIELD + 40.);
                let mut ports = |ui: &mut Ui| {
                    caption(&p, ui, "Porty i usługi");
                    grid(ui, "filter-ports", &mut |ui| {
                        filter_label(&p, ui, "Otwarte porty");
                        ui.add(
                            filter_text(&mut f.ports, "np. 22, 80, 502")
                                .desired_width(FILTER_FIELD),
                        );
                        ui.end_row();
                        filter_label(&p, ui, "Dopasowanie");
                        theme::segmented(
                            &p,
                            ui,
                            &mut f.all,
                            &[(false, "Dowolny z listy"), (true, "Wszystkie")],
                            FILTER_FIELD,
                        );
                        ui.end_row();
                        filter_label(&p, ui, "Bez portów");
                        ui.add(
                            filter_text(&mut f.exclude, "np. 23, 3389").desired_width(FILTER_FIELD),
                        );
                        ui.end_row();
                        option(
                            &p,
                            ui,
                            "Nasłuch",
                            &mut f.listening,
                            "Ma otwarte porty",
                            "Brak otwartych",
                        );
                        option(
                            &p,
                            ui,
                            "Nieustalone",
                            &mut f.unknown,
                            "Usługa nieustalona",
                            "Wszystkie ustalone",
                        );
                        choice(
                            &p,
                            ui,
                            "Usługa",
                            &mut f.service,
                            rows.iter().flat_map(|r| r.services.iter()).collect(),
                        );
                    });
                };
                let mut device = |ui: &mut Ui| {
                    caption(&p, ui, "Urządzenie");
                    grid(ui, "filter-device", &mut |ui| {
                        choice(
                            &p,
                            ui,
                            "Producent",
                            &mut f.vendor,
                            rows.iter()
                                .map(|r| &r.fields[3])
                                .filter(|s| !s.is_empty())
                                .collect(),
                        );
                        choice(
                            &p,
                            ui,
                            "Rodzaj",
                            &mut f.class,
                            rows.iter()
                                .map(|r| &r.fields[4])
                                .filter(|s| !s.is_empty())
                                .collect(),
                        );
                        filter_label(&p, ui, "Podsieć");
                        ui.add(
                            filter_text(&mut f.subnet, "CIDR lub od–do")
                                .desired_width(FILTER_FIELD),
                        );
                        ui.end_row();
                        option(&p, ui, "MAC losowy", &mut f.random, "Tak", "Nie");
                        option(
                            &p,
                            ui,
                            "Widziany",
                            &mut f.current,
                            "W bieżącym przeglądzie",
                            "Tylko w starszych",
                        );
                    });
                };
                let mut fields = |ui: &mut Ui| {
                    caption(&p, ui, "Pola opisu");
                    grid(ui, "filter-fields", &mut |ui| {
                        for (field, label) in f.empty.iter_mut().zip(EMPTY_FIELDS) {
                            option(&p, ui, label, field, "Puste", "Wypełnione");
                        }
                        option(
                            &p,
                            ui,
                            "Rejestr zasobów",
                            &mut f.register,
                            "Braki",
                            "Kompletny",
                        );
                    });
                };
                if wide {
                    ui.columns(2, |cols| {
                        ports(&mut cols[0]);
                        cols[0].add_space(8.);
                        device(&mut cols[0]);
                        fields(&mut cols[1]);
                    });
                } else {
                    ports(ui);
                    ui.add_space(8.);
                    device(ui);
                    ui.add_space(8.);
                    fields(ui);
                }
            })
            .response
    }

    fn filter_tabs(&mut self, ui: &mut Ui) {
        let p = self.p;
        let locked = self.project.locked();
        let f = &mut self.filters;
        let mut delete = None;
        let mut changed = false;
        if f.saved.is_empty() && f.naming.is_none() {
            return;
        }
        ui.horizontal_wrapped(|ui| {
            for (index, item) in f.saved.iter().enumerate() {
                let count = item
                    .conditions
                    .predicate()
                    .map(|test| self.rows.iter().filter(|r| test(r)).count())
                    .unwrap_or_default();
                let active = f.selected == item.name;
                let label = format!("{} ({count})", item.name);
                let mut button = ghost(&p, &label);
                if active {
                    button = button
                        .fill(p.accent.gamma_multiply(0.18))
                        .stroke(Stroke::new(1., p.accent));
                }
                let response = ui.add(button);
                if response.clicked() {
                    f.active = if active {
                        Conditions::default()
                    } else {
                        item.conditions.clone()
                    };
                    f.selected = if active {
                        String::new()
                    } else {
                        item.name.clone()
                    };
                }
                if !locked {
                    let mut actions = |ui: &mut Ui| {
                        if ui.button("Zmień nazwę").clicked() {
                            f.naming = Some((Some(index), item.name.clone()));
                            ui.close();
                        }
                        if ui
                            .add_enabled(
                                f.active.predicate().is_ok(),
                                Button::new("Nadpisz bieżącym"),
                            )
                            .clicked()
                        {
                            delete = Some((index, false));
                            ui.close();
                        }
                        if ui.button("Usuń").clicked() {
                            delete = Some((index, true));
                            ui.close();
                        }
                    };
                    response.context_menu(&mut actions);
                    ui.menu_button("…", actions);
                }
            }
        });
        if let Some((index, remove)) = delete {
            if remove {
                let item = f.saved.remove(index);
                if f.selected == item.name {
                    f.clear();
                }
                f.naming = None;
            } else {
                f.saved[index].conditions = f.active.clone();
                f.selected = f.saved[index].name.clone();
            }
            changed = true;
        }
        if let Some((index, mut name)) = f.naming.take() {
            let mut cancel = false;
            let mut accept = false;
            ui.horizontal_wrapped(|ui| {
                ui.label(if index.is_some() {
                    "Zmień nazwę"
                } else {
                    "Zapisz filtr"
                });
                ui.add(filter_text(&mut name, "Nazwa filtra").char_limit(48));
                let key = name.trim().to_lowercase();
                let duplicate = f
                    .saved
                    .iter()
                    .enumerate()
                    .any(|(i, v)| Some(i) != index && v.name.to_lowercase() == key);
                let valid = !key.is_empty()
                    && !duplicate
                    && (index.is_some() || f.active.predicate().is_ok());
                accept = ui.add_enabled(valid, primary(&p, "Zapisz")).clicked();
                cancel = ui.add(ghost(&p, "Anuluj")).clicked();
                if duplicate {
                    ui.colored_label(p.warn, "Nazwa jest już zajęta.");
                }
            });
            if accept {
                let name = name.trim().to_owned();
                if let Some(i) = index {
                    if f.selected == f.saved[i].name {
                        f.selected = name.clone();
                    }
                    f.saved[i].name = name;
                } else {
                    f.selected = name.clone();
                    f.saved.push(SavedFilter {
                        name,
                        conditions: f.active.clone(),
                    });
                }
                changed = true;
            } else if !cancel {
                f.naming = Some((index, name));
            }
        }
        if changed {
            self.action(Self::store_filters);
        }
    }

    pub(super) fn store_filters(&mut self) -> Result<()> {
        if let Some(db) = self.project.db.as_mut() {
            db.set_meta("ui.filters", &self.filters.json()?)?;
        }
        Ok(())
    }

    fn filters(&mut self, ui: &mut Ui) {
        let p = self.p;
        let before = self.filters.active.clone();
        let max = (ui.available_height() - 165.).max(60.);
        ScrollArea::vertical()
            .id_salt("filter-scroll")
            .max_height(max)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                let mut toggled = false;
                ui.spacing_mut().item_spacing = vec2(6., 4.);
                ui.horizontal_wrapped(|ui| {
                    let response = Frame::new()
                        .fill(p.card)
                        .stroke(Stroke::new(1., p.border))
                        .corner_radius(7)
                        .inner_margin(Margin::symmetric(12, 0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let (rect, _) =
                                    ui.allocate_exact_size(vec2(16., 26.), egui::Sense::hover());
                                theme::search_icon(ui.painter(), rect.center(), 14., p.muted);
                                ui.add(
                                    filter_text(
                                        &mut self.filters.active.text,
                                        "IP, MAC, nazwa, producent lub port",
                                    )
                                    .desired_width((ui.available_width() - 320.).clamp(150., 480.))
                                    .frame(Frame::NONE),
                                )
                            })
                            .inner
                        })
                        .inner;
                    if self.focus_search {
                        response.request_focus();
                        self.focus_search = false;
                    }
                    let count = self.filters.active.tags().len();
                    let caption = format!("Filtry ({count})");
                    let mut toggle = ghost(&p, &caption);
                    if self.filters.panel {
                        toggle = toggle.fill(p.raised).stroke(Stroke::new(1., p.accent));
                    }
                    if ui
                        .add(toggle)
                        .on_hover_text("Pokaż lub ukryj kryteria")
                        .clicked()
                    {
                        toggled = true;
                        self.filters.panel = !self.filters.panel;
                    }
                    if ui
                        .add_enabled(
                            !self.project.locked()
                                && count > 0
                                && self.filters.active.predicate().is_ok(),
                            ghost(&p, "Zapisz filtr…"),
                        )
                        .on_disabled_hover_text(if self.project.locked() {
                            "Projekt jest tylko do odczytu."
                        } else {
                            "Ustaw poprawne kryteria wyszukiwania lub filtrowania."
                        })
                        .clicked()
                    {
                        self.filters.naming = Some((None, String::new()));
                    }
                    ui.add(
                        egui::Label::new(
                            Text::new(format!(
                                "Hosty  {} / {}",
                                self.visible().len(),
                                self.rows.len()
                            ))
                            .color(p.muted),
                        )
                        .extend(),
                    );
                });
                let tags = self.filters.active.tags();
                if !tags.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        for (key, label) in tags {
                            if ui
                                .add(ghost(&p, &format!("{label}  ✕")).fill(p.raised))
                                .clicked()
                            {
                                self.filters.active.remove(key);
                            }
                        }
                        if ui.add(ghost(&p, "Wyczyść")).clicked() {
                            self.filters.clear();
                        }
                    });
                }
                let mut expansion =
                    egui::collapsing_header::CollapsingState::load_with_default_open(
                        ui.ctx(),
                        ui.make_persistent_id("network-filter-body"),
                        false,
                    );
                expansion.set_open(self.filters.panel);
                expansion.show_body_unindented(ui, |ui| {
                    if !self.filters.panel {
                        ui.disable();
                    }
                    let panel = self.filter_panel(ui);
                    let in_popup = ui
                        .data_mut(|d| d.remove_temp::<bool>(egui::Id::unique("filter-popup-click")))
                        .unwrap_or_default();
                    if !toggled && !in_popup && panel.clicked_elsewhere() {
                        self.filters.panel = false;
                        ui.ctx().request_repaint();
                    }
                });
                if self.filters.active != before {
                    self.filters.selected.clear();
                }
                if let Err(e) = self.filters.active.predicate() {
                    ui.colored_label(p.bad, e.to_string());
                }
                self.filter_tabs(ui);
            });
    }

    fn table(&mut self, ui: &mut Ui) {
        let p = self.p;
        let avail = ui.available_width();
        let widths = fit_columns(
            self.table_state.widths,
            (avail - ACTION_WIDTH - 1.).max(650.),
        );
        let columns = self.table_state.columns;
        let width = widths.iter().sum::<f32>() + ACTION_WIDTH;
        let height = (ui.available_height() - 38. - if width > avail { 8. } else { 0. }).max(60.);
        Frame::new()
            .fill(p.bg)
            .inner_margin(Margin::ZERO)
            .show(ui, |ui| {
                ui.set_width(avail);
                ui.spacing_mut().item_spacing.y = 0.;
                workspace::list_scroll_style(ui, p);
                egui::ScrollArea::horizontal()
                    .id_salt("hscroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_min_width(width);
                        if self.table_state.header(ui, p, widths) {
                            self.table_state.sort(&mut self.rows);
                        }
                        let visible = self.visible();
                        const ROW: f32 = 38.;
                        let previous = egui::scroll_area::State::load(
                            ui.ctx(),
                            ui.make_persistent_id(egui::IdSalt::new("rows")),
                        )
                        .map_or(0., |s| s.clamped_offset().y);
                        let mut scroll = ScrollArea::vertical()
                            .id_salt("rows")
                            .animated(false)
                            .max_height(height)
                            .auto_shrink([false, false]);
                        let max = (visible.len() as f32 * ROW - height).max(0.);
                        if let Some(id) = self.table_state.focus.take()
                            && let Some(n) = visible.iter().position(|&i| self.rows[i].h.id == id)
                        {
                            scroll = scroll.vertical_scroll_offset(ScrollArea::reveal(
                                previous,
                                n,
                                ROW,
                                height,
                                visible.len(),
                            ));
                        } else if previous > max {
                            scroll = scroll.vertical_scroll_offset(max);
                        }
                        self.table_state.rendered = 0;
                        scroll.show_rows(ui, ROW, visible.len(), |ui, range| {
                            self.table_state.rendered = range.len();
                            // Resolve selection before painting either the old or the new highlight.
                            let mut rows = Vec::with_capacity(range.len());
                            for &i in &visible[range] {
                                let id = self.rows[i].h.id;
                                let (_, rect) = ui.allocate_space(vec2(width, ROW));
                                let action = egui::Rect::from_center_size(
                                    egui::pos2(
                                        rect.right().min(ui.clip_rect().right())
                                            - ACTION_WIDTH / 2.,
                                        rect.center().y,
                                    ),
                                    vec2(ACTION_WIDTH - 10., 28.),
                                );
                                let response = ui
                                    .interact(
                                        action,
                                        ui.make_persistent_id(("host-row", id)),
                                        egui::Sense::click(),
                                    )
                                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                                if ScrollArea::keyboard_focus(&response) {
                                    response.scroll_to_me(None);
                                }
                                if response.clicked() {
                                    if self.table_state.panel
                                        && self.table_state.selected == Some(id)
                                    {
                                        self.table_state.collapse();
                                    } else {
                                        self.table_state.selected = Some(id);
                                        self.table_state.panel = true;
                                    }
                                    ui.ctx().request_repaint();
                                }
                                rows.push((i, rect, action, response));
                            }
                            for (i, rect, action, response) in rows {
                                let row = &self.rows[i];
                                let selected = self.table_state.selected == Some(row.h.id);
                                if selected || response.hovered() {
                                    ui.painter().rect_filled(
                                        rect,
                                        0.,
                                        if selected { p.surface } else { p.raised },
                                    );
                                }
                                ui.painter().hline(
                                    rect.x_range(),
                                    rect.bottom(),
                                    Stroke::new(1., p.border),
                                );
                                let hover = response.hovered() || response.has_focus();
                                ui.painter().rect_filled(
                                    action,
                                    7.,
                                    if hover { p.raised } else { p.card },
                                );
                                ui.painter().rect_stroke(
                                    action,
                                    7.,
                                    Stroke::new(1., if hover { p.accent2 } else { p.border }),
                                    egui::StrokeKind::Inside,
                                );
                                ui.painter().text(
                                    action.center(),
                                    egui::Align2::CENTER_CENTER,
                                    if selected && self.table_state.panel {
                                        "Zwiń"
                                    } else {
                                        "Szczegóły"
                                    },
                                    FontId::proportional(theme::UI_TEXT),
                                    p.text,
                                );
                                let clip = ui.clip_rect();
                                let mut cells = clip;
                                cells.max.x = action.left() - 5.;
                                ui.set_clip_rect(cells);
                                let mut x = rect.left();
                                for j in 0..columns.len() {
                                    let field = CATALOG[columns[j].min(CATALOG.len() - 1)].1;
                                    let mut area = egui::Rect::from_min_size(
                                        egui::pos2(x, rect.top()),
                                        vec2(widths[j], 38.),
                                    );
                                    if j == 0 {
                                        cell(
                                            ui,
                                            area,
                                            if selected { "●" } else { "" },
                                            bold(theme::UI_TEXT),
                                            p.muted,
                                        );
                                        area.min.x += 18.;
                                    }
                                    if field == 5 {
                                        row.h.category.paint(
                                            ui,
                                            area.left_center() + vec2(14., 0.),
                                            p.accent,
                                        );
                                        area.min.x += 22.;
                                    }
                                    area.min.x += 10.;
                                    area.max.x -= 4.;
                                    theme::data_cell(
                                        ui,
                                        area,
                                        &row.fields[field],
                                        if field == 1 || field == 2 {
                                            FontId::monospace(theme::UI_TEXT)
                                        } else {
                                            FontId::proportional(theme::UI_TEXT)
                                        },
                                        p.text,
                                    );
                                    x += widths[j];
                                }
                                ui.set_clip_rect(clip);
                            }
                        });
                    });
            });
    }

    pub(super) fn host_panel(&mut self, ui: &mut Ui) {
        let card = ui.available_rect_before_wrap();
        let p = self.p;
        let mut actions = CardActions {
            tab: self.table_state.tab,
            ..Default::default()
        };
        let mut changed = None;
        if let Some(id) = self.table_state.selected
            && let Some(row) = self.rows.iter().find(|r| r.h.id == id)
        {
            let mut host = self.host_edits.get(&id).unwrap_or(&row.h).clone();
            let wires = self.map_wires();
            let findings: Vec<crate::findings::Finding> = if actions.tab == 5 {
                self.findings_of(self.current)
                    .into_iter()
                    .filter(|f| f.host == id)
                    .collect()
            } else {
                Vec::new()
            };
            let mut details = ui.new_child(
                egui::UiBuilder::new()
                    .id_salt(("host-card", id))
                    .max_rect(card),
            );
            details.shrink_clip_rect(card);
            if self.detail(&mut details, &mut host, &mut actions, &wires, &findings) {
                changed = Some(host);
            }
            if actions.remove
                && let Some(&visit) = self.project.review_visits.get(self.current)
            {
                let label = self
                    .rows
                    .iter()
                    .find(|r| r.h.id == id)
                    .map(|row| format!("{}  {}  {}", row.fields[1], row.fields[5], row.fields[2]))
                    .unwrap_or_else(|| id.to_string());
                self.table_state.removal = Some((visit, id, label));
            }
        } else {
            ui.centered_and_justified(|ui| {
                ui.label(
                    Text::new("Wybierz hosta z tabeli")
                        .size(theme::UI_TEXT)
                        .color(p.muted),
                );
            });
        }
        self.table_state.tab = actions.tab;
        if let Some(h) = changed {
            self.host_edits.insert(h.id, h.clone());
            self.touch(|d| d.host = true);
            self.apply_host(&h);
        }
        let CardActions {
            save,
            full,
            map,
            audit,
            ..
        } = actions;
        if let Some(id) = map {
            self.show_on_map(id);
        }
        if let Some(key) = audit {
            self.jump(2);
            self.workspace.reports = false;
            self.workspace.review_tab = super::audit::ReviewTab::Findings;
            self.audit.only = None;
            self.audit.resolved = true;
            self.audit.open = Some(key);
        }
        if save {
            self.action(Self::save_host_edits);
        }
        if let Some(ip) = full {
            self.full_tcp = Some(ip);
            self.action(|s| {
                s.start_scan()?;
                s.jump(0);
                Ok(())
            });
        }
    }

    fn detail(
        &self,
        ui: &mut Ui,
        h: &mut Host,
        actions: &mut CardActions,
        wires: &[super::map::Wire],
        findings: &[crate::findings::Finding],
    ) -> bool {
        let p = self.p;
        let id = h.id;
        let old = self.delta.missing.contains(&id) || self.delta.unchecked.contains(&id);
        let r = &self.project.reviews[if old {
            self.previous.unwrap_or(self.current)
        } else {
            self.current
        }];
        let ev = &crate::classify::Evidence {
            observations: r
                .scan
                .observations
                .iter()
                .filter(|o| o.host_id == id)
                .collect(),
            services: r.scan.services.iter().filter(|s| s.host_id == id).collect(),
        };
        let mut edited = false;
        let ip = (!old)
            .then(|| ev.first(Ip).parse::<IpAddr>().ok())
            .flatten();
        let detected = values(ev, Name);
        let name = if h.label.trim().is_empty() {
            detected.clone()
        } else {
            h.label.trim().to_owned()
        };
        let mine = wires
            .iter()
            .filter(|w| w.a == id || w.b == id)
            .collect::<Vec<_>>();
        let names = |other: Uuid| {
            self.rows
                .iter()
                .find(|r| r.h.id == other)
                .map_or_else(|| "—".to_owned(), super::map::short_name)
        };
        let width = ui.available_width();
        let row_height = 28.;
        ui.spacing_mut().item_spacing = vec2(6., 4.);
        ui.spacing_mut().interact_size.y = row_height;
        ui.spacing_mut().button_padding = vec2(6., 2.);
        let address = shown(h, ev, Ip);
        let title = if name.is_empty() {
            if address.is_empty() {
                h.category.label()
            } else {
                &address
            }
        } else {
            &name
        };
        let heading = (width - if self.dirty.host { 148. } else { 115. }).max(34.);
        ui.horizontal(|ui| {
            let (badge, response) = ui.allocate_exact_size(vec2(22., 34.), egui::Sense::hover());
            h.category.paint(ui, badge.center(), p.accent2);
            response.on_hover_text(h.category.label());
            let text = if heading > 280. && title != address && !address.is_empty() {
                format!("{title}   ·   {address}")
            } else {
                title.to_owned()
            };
            ui.allocate_ui_with_layout(
                vec2(heading - 32., 34.),
                Flow::left_to_right(Align::Center),
                |ui| {
                    ui.set_min_width(heading - 32.);
                    ui.add(egui::Label::new(Text::new(text).font(bold(theme::UI_TEXT))).truncate())
                        .on_hover_text(format!("{title}  ·  {address}  ·  {}", shown(h, ev, Mac)));
                },
            );
            ui.with_layout(Flow::right_to_left(Align::Center), |ui| {
                let size = vec2(27., 28.);
                if !self.dirty.host {
                    actions.remove = chrome::tool(
                        ui,
                        p,
                        chrome::Icon::Trash,
                        "Usuń hosta z tego przeglądu",
                        size,
                        self.can_change_hosts(),
                    )
                    .clicked();
                }
                if let Some(ip) = ip {
                    let minutes = 65_535 * 4 / self.profile.limits().per_second.max(1) / 60;
                    if chrome::tool(
                        ui,
                        p,
                        chrome::Icon::Scan,
                        &format!("Pełny skan TCP · porty 1–65535 · ok. {minutes} min"),
                        size,
                        !self.busy()
                            && self.project.db.is_some()
                            && !self.project.locked()
                            && self.profile != Profile::PassiveOnly,
                    )
                    .clicked()
                    {
                        actions.full = Some(ip);
                    }
                }
                if chrome::tool(ui, p, chrome::Icon::Network, "Pokaż na mapie", size, true)
                    .clicked()
                {
                    actions.map = Some(id);
                }
                if self.dirty.host {
                    actions.save = ui
                        .button(Text::new("Zapisz").size(theme::UI_TEXT).color(p.accent2))
                        .on_hover_text("Zapisz opis")
                        .clicked();
                }
            });
        });
        let columns = if width < 440. { 3 } else { 6 };
        for group in CARD_TABS.chunks(columns) {
            theme::segmented(&p, ui, &mut actions.tab, group, width);
        }
        let tab = actions.tab;
        let content = |ui: &mut Ui| {
            ui.set_width(ui.available_width());
            if h.manual(Ip).is_some_and(|v| v != ev.first(Ip)) {
                ui.label(
                    Text::new(format!("Adres źródłowy w przeglądzie: {}", ev.first(Ip)))
                        .size(theme::UI_TEXT)
                        .color(p.warn),
                );
            }
            match tab {
                0 | 4 => {
                    ui.add_enabled_ui(!self.project.locked(), |ui|{
                    ui.spacing_mut().item_spacing.x=5.;
                    let field = |ui:&mut Ui,label:&str,value:&mut String,hint:String|{
                        ui.horizontal(|ui|{
                            ui.spacing_mut().item_spacing.x=5.;
                            let label_width=104.;
                            Self::host_field_label(ui,p,label,label_width);
                            let tip=if hint.is_empty(){label.to_owned()}else{format!("W przeglądzie · {hint}\nWyczyść pole, aby przywrócić tę wartość.")};
                            ui.add(egui::TextEdit::singleline(value)
                                .font(FontId::proportional(theme::UI_TEXT))
                                .margin(Margin::symmetric(6,0))
                                .min_size(vec2(0.,row_height))
                                .align(egui::Align2::LEFT_CENTER)
                                .desired_width(ui.available_width())
                                .hint_text(if hint.is_empty(){Text::new("—")}else{Text::new(hint).color(p.muted)}))
                                .on_hover_text(tip).changed()
                        }).inner
                    };
                    let observation = |ui:&mut Ui,h:&mut Host,key|{
                        let mut v=h.details.get(&key).cloned().unwrap_or_default();
                        let changed=field(ui,key_label(key),&mut v,values(ev,key));
                        if changed {
                            if v.is_empty(){h.details.remove(&key);}else{h.details.insert(key,v);}
                        }
                        changed
                    };
                    if tab==0 {
                        edited |= field(ui,"Nazwa",&mut h.label,detected);
                        edited |= Self::category_picker(ui,p,h);
                        if let Some(sg) = crate::classify::suggest(ev, ev.first(Ttl).parse().ok()) {
                            let taken = h.details.get(&Os).is_some_and(|v| *v == sg.os)
                                && sg.kind.is_none_or(|k| k == h.category);
                            if !taken {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(Text::new(format!("Podpowiedź: {} ({})", sg.os, sg.reasons.join(", "))).size(theme::UI_TEXT).color(p.muted));
                                    if ui.add(ghost(&p, "Przyjmij")).on_hover_text("Ustawia system i kategorię ręcznie. Program nie przypisuje ich sam.").clicked() {
                                        h.details.insert(Os, sg.os.clone());
                                        if let Some(k) = sg.kind { h.category = k; }
                                        edited = true;
                                    }
                                });
                            }
                        }
                        edited |= field(ui,"Rola",&mut h.role,String::new());
                        ui.separator();
                        edited |= observation(ui,h,Ip);
                        edited |= observation(ui,h,Mac);
                        edited |= field(ui,"Lokalizacja",&mut h.location,String::new());
                        ui.separator();
                        edited |= field(ui,"Producent",&mut h.vendor,values(ev,Vendor));
                        edited |= field(ui,"Model",&mut h.model,values(ev,Model));
                        edited |= field(ui,"Firmware",&mut h.firmware,values(ev,Firmware));
                        ui.separator();
                        ui.label(Text::new("Rejestr aktywów").size(theme::UI_TEXT).color(p.muted));
                        edited |= field(ui,"Właściciel",&mut h.asset.owner,String::new());
                        ui.horizontal(|ui| {
                            Self::host_field_label(ui, p, "Krytyczność", 104.);
                            let old = h.asset.criticality;
                            egui::ComboBox::from_id_salt(("criticality", h.id))
                                .width(ui.available_width())
                                .selected_text(old.label())
                                .show_ui(ui, |ui| {
                                    for c in crate::model::Criticality::ALL {
                                        ui.selectable_value(&mut h.asset.criticality, c, c.label());
                                    }
                                });
                            edited |= old != h.asset.criticality;
                        });
                        edited |= field(ui,"Funkcja",&mut h.asset.function,String::new());
                        edited |= field(ui,"Koniec wsparcia",&mut h.asset.eol,"RRRR-MM-DD".into());
                        edited |= field(ui,"Nr inwentarzowy",&mut h.asset.asset_id,String::new());
                        ui.horizontal(|ui| {
                            Self::host_field_label(ui, p, "Weryfikacja", 104.);
                            let text = h.asset.verified.map_or("nie zweryfikowano".to_owned(), local);
                            ui.label(Text::new(text).size(theme::UI_TEXT).color(p.muted));
                            if ui.add(ghost(&p, "Zweryfikowano dziś")).clicked() {
                                h.asset.verified = Some(crate::domain::now());
                                edited = true;
                            }
                        });
                    }else{
                        for key in [Serial,Os,Protocol,Vlan,Segment,Prefix,Gateway,RoutedVia,Egress]{
                            edited |= observation(ui,h,key);
                        }
                        ui.add_space(2.);
                        edited |= ui.add(egui::TextEdit::multiline(&mut h.note).hint_text("Notatka o urządzeniu…").desired_rows(2).desired_width(f32::INFINITY)).changed();
                    }
                });
                }
                1 => {
                    use crate::model::PortState::*;
                    let mut services = ev
                        .services
                        .iter()
                        .copied()
                        .filter(|s| matches!(s.state, Open | OpenOrFiltered))
                        .collect::<Vec<_>>();
                    services.sort_by_key(|s| (s.name.is_empty(), s.port, &s.proto));
                    if services.is_empty() {
                        ui.label(Text::new("Brak otwartych portów").color(p.muted));
                    }
                    ui.spacing_mut().item_spacing.y = 4.;
                    for s in services {
                        ui.horizontal(|ui| {
                            theme::pill(ui, &format!("{}/{}", s.proto, s.port), p.text, p.raised);
                            let (text, color) = if s.name.is_empty() {
                                ("usługa nieustalona", p.muted)
                            } else {
                                (s.name.as_str(), p.text)
                            };
                            ui.label(Text::new(text).size(theme::UI_TEXT).color(color));
                            if !s.banner.is_empty() && !s.name.is_empty() {
                                ui.add(
                                    egui::Label::new(
                                        Text::new(&s.banner).size(theme::UI_TEXT).color(p.muted),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(&s.banner);
                            }
                        });
                    }
                    for (title, list) in port_groups(&ev.services)
                        .into_iter()
                        .filter(|(t, _)| *t == "Filtrowane" || *t == "Zamknięte")
                    {
                        ui.add_space(4.);
                        ui.label(
                            Text::new(format!("{title} ({})", list.len()))
                                .size(theme::UI_TEXT)
                                .color(p.muted),
                        );
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = vec2(4., 4.);
                            for s in list {
                                theme::pill(
                                    ui,
                                    &format!("{}/{}", s.proto, s.port),
                                    p.muted,
                                    p.raised,
                                );
                            }
                        });
                    }
                }
                2 => {
                    if mine.is_empty() {
                        ui.label(
                            Text::new("Brak połączeń. Możesz je dodać na mapie hostów.")
                                .size(theme::UI_TEXT)
                                .color(p.muted),
                        );
                    }
                    for w in &mine {
                        let (other, here, there) = w.ends(id);
                        ui.horizontal_wrapped(|ui| {
                            theme::pill(ui, w.medium.short(), p.text, p.raised);
                            ui.label(
                                Text::new(format!(
                                    "{}  →  {}",
                                    super::map::port(here),
                                    names(other)
                                ))
                                .font(bold(theme::UI_TEXT)),
                            );
                            ui.label(
                                Text::new(format!(
                                    "·  port {}   ·   {}   ·   {}",
                                    super::map::port(there),
                                    w.origin(),
                                    w.certainty()
                                ))
                                .size(theme::UI_TEXT)
                                .color(p.muted),
                            );
                        });
                    }
                }
                5 => {
                    if findings.is_empty() {
                        ui.label(
                            Text::new("Brak ustaleń dla tego hosta w bieżącym przeglądzie.")
                                .size(theme::UI_TEXT)
                                .color(p.muted),
                        );
                    }
                    for f in findings {
                        let key = f.key();
                        let decision = self.project.decisions.get(&key);
                        ui.horizontal_wrapped(|ui| {
                            theme::pill(
                                ui,
                                f.severity.label(),
                                p.bg,
                                super::audit::color(&p, f.severity),
                            );
                            ui.label(Text::new(&f.title).font(bold(theme::UI_TEXT)));
                            if let Some((proto, n)) = &f.port {
                                ui.label(
                                    Text::new(format!("{n}/{proto}"))
                                        .size(theme::UI_TEXT)
                                        .color(p.muted),
                                );
                            }
                            if decision.is_some() {
                                theme::pill(ui, "rozstrzygnięte", p.text, p.raised);
                            }
                        });
                        ui.label(Text::new(&f.evidence).size(theme::UI_TEXT).color(p.muted));
                        if ui.add(ghost(&p, "Otwórz w audycie")).clicked() {
                            actions.audit = Some(key);
                        }
                        ui.separator();
                    }
                }
                _ => {
                    if let Some(prev) = self.previous {
                        ui.label(
                            Text::new(format!(
                                "Porównanie {} → {}",
                                local(self.project.reviews[prev].scan.started),
                                local(self.project.reviews[self.current].scan.started)
                            ))
                            .font(bold(theme::UI_TEXT)),
                        );
                        if let Some(fields) = self.delta.changed.get(&id) {
                            for change in fields {
                                ui.label(crate::diff::describe(change));
                            }
                        } else {
                            let status = self.delta.status(id);
                            ui.label(if status.is_empty() {
                                "bez zmian"
                            } else {
                                status
                            });
                        }
                        ui.separator();
                    }
                    for entry in
                        crate::diff::timeline_cached(&self.project.reviews, &self.history, id)
                    {
                        ui.horizontal_top(|ui| {
                            ui.label(
                                Text::new(local(entry.at))
                                    .size(theme::UI_TEXT)
                                    .color(p.muted),
                            );
                            ui.vertical(|ui| {
                                for event in entry.events {
                                    ui.label(event);
                                }
                            });
                        });
                    }
                    ui.separator();
                    ui.collapsing("Skąd to wiemy", |ui| {
                        for key in [
                            Ip, Mac, Vendor, Model, Firmware, Serial, Os, Vlan, Segment, RoutedVia,
                            Prefix, Gateway, Protocol, Egress,
                        ] {
                            if h.manual(key).is_some() {
                                ui.label(format!("{} · wpisano ręcznie", key_label(key)));
                            }
                        }
                        for (key, sources, at) in provenance(&r.scan, id) {
                            ui.label(format!(
                                "{} · {} · {}",
                                key_label(key),
                                sources.join(", "),
                                local(at)
                            ));
                        }
                        for (net, how) in located(ev, r, &self.cards) {
                            ui.label(format!("{net} · {how}"));
                        }
                        for link in self
                            .map
                            .links
                            .iter()
                            .filter(|l| l.a_host == id || l.b_host == id)
                        {
                            ui.label(format!(
                                "{} · {}",
                                relation(link),
                                confidence(link.confidence)
                            ));
                        }
                    });
                }
            }
            if let Some(r) = ui
                .memory(|m| m.focused())
                .and_then(|id| ui.ctx().read_response(id))
                && ScrollArea::keyboard_focus(&r)
                && ui.min_rect().contains(r.rect.center())
            {
                r.scroll_to_me(None);
            }
        };
        egui::ScrollArea::vertical()
            .id_salt(("host-details", id, tab))
            .max_height(ui.available_height())
            .min_scrolled_height(0.)
            .auto_shrink([false, false])
            .show(ui, content);
        edited
    }
}

pub(super) fn key_label(key: ObservationKey) -> &'static str {
    match key {
        Ip => "IP",
        Mac => "MAC",
        Name => "Nazwa",
        Vendor => "Producent",
        Model => "Model",
        Firmware => "Firmware",
        Serial => "Numer seryjny",
        Os => "System",
        Vlan => "VLAN",
        Gateway => "Brama",
        Prefix => "Podsieć",
        RoutedVia => "Za bramą",
        Segment => "Segment",
        Protocol => "Protokół",
        Egress => "Wyjście",
        Rtt => "Czas odpowiedzi (ms)",
        Attempts => "Próby ICMP",
        ForeignIp => "Inna adresacja",
        OsHint => "Podpowiedź systemu",
        Tls => "TLS",
        SnmpAccess => "Dostęp SNMP",
        Ttl => "TTL",
    }
}

pub(super) const CARD_TABS: [(usize, &str); 6] = [
    (0usize, "Dane"),
    (4, "Więcej"),
    (1, "Porty"),
    (2, "Łącza"),
    (5, "Ustalenia"),
    (3, "Historia"),
];

impl App {
    pub(super) fn can_change_hosts(&self) -> bool {
        self.project.db.is_some()
            && !self.project.locked()
            && !self.busy()
            && self.pending.is_none()
            && !self.dirty.host
    }

    pub(super) fn removed_in_review(&self) -> Option<&BTreeSet<Uuid>> {
        self.project
            .removed_hosts
            .get(self.project.review_visits.get(self.current)?)
    }

    pub(super) fn set_removed_host(&mut self, visit: Uuid, host: Option<Uuid>) -> Result<()> {
        ensure!(
            self.can_change_hosts() && self.project.review_visits.get(self.current) == Some(&visit),
            "Nie można teraz zmienić tego przeglądu."
        );
        let mut ids = self.project.removed_hosts.clone();
        if let Some(id) = host {
            ensure!(
                self.rows.iter().any(|r| r.h.id == id),
                "Host nie jest już widoczny."
            );
            ids.entry(visit).or_default().insert(id);
        } else {
            ids.remove(&visit);
        }
        self.project
            .db
            .as_mut()
            .context("Brak projektu")?
            .set_meta("ui.removed_hosts.v1", &serde_json::to_string(&ids)?)?;
        self.project.removed_hosts = ids;
        self.project.rebuild();
        self.history.clear();
        self.table_state.collapse();
        self.refresh();
        self.message = if host.is_some() {
            "Usunięto hosta z przeglądu. Przywracanie w menu Edytuj."
        } else {
            "Przywrócono hosty w tym przeglądzie."
        }
        .into();
        Ok(())
    }

    pub(super) fn confirm_host_removal(&mut self, ctx: &egui::Context) {
        let Some((visit, id, label)) = self.table_state.removal.clone() else {
            return;
        };
        let (mut cancel, mut yes) = (false, false);
        let close = dialog::show(
            ctx,
            self.p,
            egui::Id::unique("remove-host"),
            chrome::Icon::Trash,
            "Usunąć hosta z przeglądu?",
            440.,
            |ui| {
                ui.label(Text::new(label.trim()).font(bold(theme::UI_TEXT)));
                dialog::note(
                    ui,
                    self.p,
                    "Host zniknie z tego przeglądu. Zachowasz dane źródłowe i pozostałe przeglądy. Nowy skan może wykryć go ponownie. Usunięte hosty przywrócisz w menu Edytuj.",
                );
                (cancel, yes) =
                    dialog::footer(ui, self.p, "Usuń hosta", self.can_change_hosts(), true);
            },
        );
        if cancel || close || yes {
            self.table_state.removal = None;
        }
        if yes && !close && !cancel {
            self.action(|s| s.set_removed_host(visit, Some(id)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn outside_click_closes_filters_without_resetting_them() {
        let ctx = egui::Context::default();
        let mut a = App::default();
        a.set_mode(&ctx, Mode::Dark);
        a.filters.active.ports = "80".into();
        let frame = |a: &mut App, events| {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        vec2(1100., 900.),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| a.filters(ui),
            );
            out.textures_delta.clear();
            out.shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::Shape::Text(t) => Some((
                        t.galley.text().to_owned(),
                        t.visual_bounding_rect().center(),
                    )),
                    _ => None,
                })
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let click = |a: &mut App, pos| {
            frame(a, vec![egui::Event::PointerMoved(pos)]);
            for pressed in [true, false] {
                frame(
                    a,
                    vec![egui::Event::PointerButton {
                        pos,
                        pressed,
                        button: egui::PointerButton::Primary,
                        modifiers: Default::default(),
                    }],
                );
            }
        };
        let labels = frame(&mut a, vec![]);
        click(
            &mut a,
            *labels
                .iter()
                .find(|(k, _)| k.starts_with("Filtry ("))
                .unwrap()
                .1,
        );
        assert!(a.filters.panel);
        let labels = frame(&mut a, vec![]);
        click(&mut a, labels["Otwarte porty"]);
        assert!(a.filters.panel);
        click(&mut a, labels["Dowolne"]);
        let options = frame(&mut a, vec![]);
        let item = options
            .iter()
            .find(|(k, _)| !labels.contains_key(*k) && !k.is_empty())
            .unwrap();
        click(&mut a, *item.1);
        assert!(a.filters.panel);
        click(&mut a, egui::pos2(100., 870.));
        assert!(!a.filters.panel);
        assert_eq!(a.filters.active.ports, "80");
    }

    #[test]
    fn columns_can_be_chosen_swapped_reset_and_persist() -> Result<()> {
        let mut a = App::default();
        a.show_sample()?;
        let segment = CATALOG.iter().position(|c| c.0 == "Segment").unwrap();
        a.table_state.set_column(4, segment);
        assert_eq!(a.table_state.column(4).0, "Segment");
        // Kolumna już widoczna zamienia się miejscami zamiast się dublować.
        a.table_state.set_column(0, segment);
        assert_eq!(a.table_state.column(0).0, "Segment");
        assert_eq!(a.table_state.column(4).0, "IP");
        a.refresh();
        assert!(a.rows.iter().all(|r| !r.fields[16].is_empty()));
        let mut b = App::default();
        b.restore_prefs(&a.prefs_json());
        assert_eq!(b.table_state.columns, a.table_state.columns);
        b.restore_prefs(r#"{"columns3":[0,0,1,2,3]}"#);
        b.table_state.reset_columns();
        assert_eq!(b.table_state.columns, DEFAULT_COLUMNS);
        for order in 0..5 {
            a.table_state.order = order;
            a.table_state.sort(&mut a.rows);
        }
        Ok(())
    }

    #[test]
    fn register_filter_follows_template_fields() -> Result<()> {
        let mut app = App::default();
        app.show_sample()?;
        let all = app.rows.len();
        app.filters.only_missing_register();
        assert_eq!(app.visible().len(), all, "nikt nie ma właściciela");
        let id = app.rows[0].h.id;
        app.rows[0].h.asset.owner = "Utrzymanie ruchu".into();
        app.rows[0].h.asset.criticality = crate::model::Criticality::High;
        assert!(!app.visible().iter().any(|&i| app.rows[i].h.id == id));
        app.filters.set_required(&["eol".to_owned()]);
        assert_eq!(app.visible().len(), all, "brak daty końca wsparcia");
        Ok(())
    }

    #[test]
    fn segment_filter_keeps_only_hosts_of_that_segment() -> Result<()> {
        let mut a = App::default();
        a.show_sample()?;
        let all = a.visible().len();
        assert!(all > 1);
        let other = Uuid::new_v4();
        a.rows[0].segment = other;
        a.filters.only_segment(other, "Biuro".into());
        assert_eq!(a.visible(), vec![0]);
        assert!(
            a.filters
                .active
                .tags()
                .iter()
                .any(|(_, t)| t == "Segment: Biuro")
        );
        a.filters.active.remove(19);
        assert_eq!(a.visible().len(), all);
        Ok(())
    }

    #[test]
    fn filter_conditions_and_intersection() -> Result<()> {
        let mut a = App::default();
        a.show_sample()?;
        a.rows.truncate(1);
        let row = &mut a.rows[0];
        row.open = [22, 502].into();
        row.services = ["Modbus".into()].into();
        row.fields[3] = "Test".into();
        row.random = Some(true);
        row.change = 0;
        row.ips.insert("198.51.100.8".parse()?);
        row.ot = true;
        let mut check = |conditions: Conditions, ok: bool| {
            a.filters.active = conditions;
            assert_eq!(a.visible().len(), usize::from(ok));
        };
        let base = Conditions::default();
        check(
            Conditions {
                text: "BRAMA".into(),
                ..base.clone()
            },
            true,
        );
        check(
            Conditions {
                changes: [false, true, true, false, false],
                ..base.clone()
            },
            false,
        );
        check(
            Conditions {
                ports: "22, 23".into(),
                ..base.clone()
            },
            true,
        );
        check(
            Conditions {
                ports: "22, 23".into(),
                all: true,
                ..base.clone()
            },
            false,
        );
        check(
            Conditions {
                ports: "22,502".into(),
                all: true,
                ..base.clone()
            },
            true,
        );
        check(
            Conditions {
                service: "Modbus".into(),
                ..base.clone()
            },
            true,
        );
        check(
            Conditions {
                vendor: "Inny".into(),
                ..base.clone()
            },
            false,
        );
        check(
            Conditions {
                subnet: "198.51.100.0/24".into(),
                ..base.clone()
            },
            true,
        );
        check(
            Conditions {
                subnet: "198.51.100.8–198.51.100.10".into(),
                ..base.clone()
            },
            true,
        );
        check(
            Conditions {
                subnet: "błąd".into(),
                ..base.clone()
            },
            false,
        );
        check(
            Conditions {
                random: Some(false),
                ..base.clone()
            },
            false,
        );
        check(
            Conditions {
                current: Some(false),
                ..base.clone()
            },
            false,
        );
        let mut empty = [None; 6];
        empty[5] = Some(true);
        check(
            Conditions {
                empty,
                ..base.clone()
            },
            true,
        );
        for service in ["Modbus", "SSH"] {
            check(
                Conditions {
                    service: service.into(),
                    vendor: "Test".into(),
                    random: Some(true),
                    ..base.clone()
                },
                service == "Modbus",
            );
        }
        check(
            Conditions {
                ot: true,
                ..base.clone()
            },
            true,
        );
        a.filters.panel = true;
        let ctx = egui::Context::default();
        a.set_mode(&ctx, Mode::Dark);
        let mut out = ctx.run_ui(Default::default(), |ui| a.filters(ui));
        out.textures_delta.clear();
        Ok(())
    }

    #[test]
    fn excluded_ports_unknown_services_and_kind_narrow_the_list() -> Result<()> {
        let mut a = App::default();
        a.show_sample()?;
        a.rows.truncate(2);
        a.rows[0].open = [23, 502].into();
        a.rows[0].unknown = true;
        a.rows[0].fields[4] = "Sterownik".into();
        a.rows[1].open.clear();
        a.rows[1].unknown = false;
        a.rows[1].fields[4] = "Komputer".into();
        let mut count = |conditions: Conditions| {
            a.filters.active = conditions;
            a.visible().len()
        };
        let base = Conditions::default();
        let exclude = |s: &str| Conditions {
            exclude: s.into(),
            ..Default::default()
        };
        assert_eq!(count(exclude("23")), 1);
        assert_eq!(count(exclude("80, 443")), 2);
        assert_eq!(
            count(exclude("abc")),
            0,
            "błędna lista portów nie pokazuje nic"
        );
        let unknown = |b| Conditions {
            unknown: Some(b),
            ..Default::default()
        };
        assert_eq!(count(unknown(true)), 1);
        assert_eq!(count(unknown(false)), 1);
        let listening = |b| Conditions {
            listening: Some(b),
            ..Default::default()
        };
        assert_eq!(count(listening(true)), 1);
        assert_eq!(count(listening(false)), 1);
        assert_eq!(
            count(Conditions {
                class: "Komputer".into(),
                ..base.clone()
            }),
            1
        );
        // Porty 502 bez 23: tylko host bez telnetu.
        assert_eq!(
            count(Conditions {
                ports: "502".into(),
                exclude: "23".into(),
                ..base.clone()
            }),
            0
        );
        assert_eq!(
            count(Conditions {
                unknown: Some(true),
                ..base.clone()
            }),
            1
        );
        assert_eq!(
            count(Conditions {
                ports: "21, 23, 80, 8080".into(),
                ..base.clone()
            }),
            1
        );
        // Każdy nowy warunek ma etykietę i daje się usunąć z paska.
        let mut all = Conditions {
            exclude: "23".into(),
            unknown: Some(true),
            listening: Some(false),
            class: "Komputer".into(),
            ..base
        };
        let tags = all.tags();
        assert_eq!(tags.len(), 4);
        for (key, _) in tags {
            all.remove(key);
        }
        assert!(all == Conditions::default());
        Ok(())
    }

    #[test]
    fn saved_filter_survives_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("test.nexora");
        drop(Store::create(&path, "Test")?);
        let mut app = App::default();
        app.open(path.clone())?;
        app.filters.saved.push(SavedFilter {
            name: "Modbus".into(),
            conditions: Conditions {
                service: "Modbus".into(),
                ..Default::default()
            },
        });
        app.store_filters()?;
        drop(app);
        let mut b = App::default();
        b.open(path)?;
        assert_eq!(b.filters.saved[0].conditions.service, "Modbus");
        b.filters.selected = b.filters.saved[0].name.clone();
        assert!(b.export_name("Hosts").starts_with("Hosts_test_Modbus"));
        Ok(())
    }

    #[test]
    fn all_columns_sort_in_both_directions_and_widths_persist() -> Result<()> {
        let mut a = App::default();
        a.show_sample()?;
        a.rows.truncate(2);
        let id = a.rows[0].h.id;
        for (i, row) in a.rows.iter_mut().enumerate() {
            row.change = i;
            row.address = Some(format!("192.0.2.{}", i + 9).parse()?);
            row.h.last_seen = 100 + i as i64;
            for k in [2, 3, 5, 7] {
                row.fields[k] = ["alpha", "Beta"][i].into();
            }
        }
        for order in 0..5 {
            a.table_state.order = order;
            for descending in [true, false] {
                a.table_state.descending = descending;
                a.table_state.sort(&mut a.rows);
                assert_eq!(a.rows[usize::from(descending)].h.id, id);
            }
        }
        a.table_state.widths[2] = 223.;
        let mut b = App::default();
        b.restore_prefs(&a.prefs_json());
        assert_eq!(b.table_state.widths, a.table_state.widths);
        // Kolumny wypełniają tabelę i nie są węższe niż minimum.
        for avail in [600., 900., 1366., 2400.] {
            let w = fit_columns(a.table_state.widths, avail);
            assert!((w.iter().sum::<f32>() - avail).abs() < 0.5, "{avail}");
            assert!(w.iter().all(|w| *w >= MIN_COLUMN - 0.01));
        }
        assert_eq!(fit_columns(a.table_state.widths, 300.), [MIN_COLUMN; 5]);
        assert_eq!(
            DEFAULT_COLUMNS.map(|c| CATALOG[c].0),
            ["IP", "MAC", "Nazwa", "Producent", "Model"]
        );
        Ok(())
    }

    #[test]
    fn groups_skip_empty_and_order_by_state_then_port() {
        use crate::model::{PortState::*, Service};
        let list = [
            (Closed, 80),
            (Open, 443),
            (Filtered, 25),
            (Open, 22),
            (OpenOrFiltered, 53),
        ]
        .map(|(state, port)| Service {
            host_id: Uuid::nil(),
            proto: "tcp".into(),
            port,
            state,
            name: String::new(),
            banner: String::new(),
            at: 1,
        });
        let groups = port_groups(&list.iter().collect::<Vec<_>>());
        assert_eq!(
            groups.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
            [
                "Otwarte",
                "Otwarte lub filtrowane",
                "Filtrowane",
                "Zamknięte"
            ]
        );
        assert_eq!(
            groups[0].1.iter().map(|s| s.port).collect::<Vec<_>>(),
            [22, 443]
        );
        assert_eq!(port_groups(&[&list[0]]).len(), 1);
    }
}
