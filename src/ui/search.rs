use super::*;
use std::path::Path;

use super::audit::ReviewTab;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    Scan,
    Network,
    Reviews,
    Projects,
    Settings,
    Help,
    Options,
    Hosts,
    Map,
    Zones,
    History,
    Tab(ReviewTab),
    Card(usize),
}
impl Scope {
    fn all() -> impl Iterator<Item = Self> {
        use Scope::*;
        [
            Scan, Network, Reviews, Projects, Settings, Help, Options, Hosts, Map, Zones, History,
        ]
        .into_iter()
        .chain(ReviewTab::ALL.map(|(tab, _)| Tab(tab)))
        .chain(hosts::CARD_TABS.map(|(n, _)| Card(n)))
    }
    fn name(self) -> &'static str {
        use Scope::*;
        match self {
            Scan => "Skan",
            Network => "Sieć",
            Reviews => "Przeglądy",
            Projects => "Projekty",
            Settings => "Ustawienia",
            Help => "Pomoc",
            Options => "Opcje skanu",
            Hosts => "Lista hostów",
            Map => "Mapa",
            Zones => "Strefy",
            History => "Historia przeglądów",
            Tab(tab) => ReviewTab::ALL.iter().find(|(t, _)| *t == tab).unwrap().1,
            Card(n) => match n {
                0 => "Dane hosta",
                1 => "Porty hosta",
                2 => "Łącza hosta",
                3 => "Historia hosta",
                4 => "Więcej o hoście",
                _ => "Ustalenia hosta",
            },
        }
    }
    fn parent(self) -> Option<Self> {
        use Scope::*;
        match self {
            Options => Some(Scan),
            Hosts | Map | Zones => Some(Network),
            History | Tab(_) => Some(Reviews),
            Card(_) => Some(Hosts),
            _ => None,
        }
    }
    fn aliases(self) -> &'static str {
        use Scope::*;
        match self {
            Scan => "połączenie interfejs karta sieciowa zakres adresów segment",
            Options => "profil porty tcp snmp sterowniki ot opcje dodatkowe",
            Settings => "wygląd motyw logo język powiadomienia raporty licencje",
            Projects => "foldery biblioteka pliki ostatnie przypięte",
            Help => "klawiatura instrukcja skróty",
            Network => "hosty adresy ip mac",
            Hosts => "hosty filtry tabela ip mac",
            Map => "mapa sieci topologia",
            Zones => "segmenty vlan",
            Reviews => "historia przeglądów",
            Tab(ReviewTab::Compare) => "porównanie zmiany",
            Tab(ReviewTab::Reports) => "eksport raportów",
            _ => "",
        }
    }
    fn parse(name: &str) -> Option<Self> {
        let name = fold(name.trim());
        match name.as_str() {
            "hosty" => Some(Self::Hosts),
            "mapa sieci" => Some(Self::Map),
            "foldery" => Some(Self::Projects),
            "pomoc i skroty" => Some(Self::Help),
            _ => Self::all().find(|v| fold(v.name()) == name),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Target {
    Command(Command),
    Scope(Scope),
    Open(Scope),
    Folder(PathBuf),
    Project(PathBuf),
    Host(Uuid, Scope),
    Segment(Uuid, String),
    Review(usize, Option<ReviewTab>),
    Finding(String),
    Action(Uuid),
    Section(Scope, &'static str),
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Open,
    View,
    Command,
    Folder,
    Project,
    Section,
    Segment,
    Host,
    Review,
    Finding,
    Action,
}
impl Kind {
    fn label(self) -> &'static str {
        match self {
            Self::View => "Widok",
            Self::Command => "Polecenie",
            Self::Open => "Otwórz widok",
            Self::Folder => "Folder",
            Self::Project => "Projekt",
            Self::Segment => "Segment",
            Self::Host => "Host",
            Self::Review => "Przegląd",
            Self::Finding => "Ustalenie",
            Self::Action => "Działanie",
            Self::Section => "Sekcja",
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Command {
    New,
    Folder,
    Import,
    Save,
    Copy,
    TemplateIn,
    TemplateOut,
    ProfileIn,
    ProfileOut,
    BackupIn,
    BackupOut,
    Csv,
}
impl Command {
    fn available(self, a: &App) -> bool {
        use Command::*;
        let idle = !a.busy() && a.pending.is_none();
        match self {
            New | Import | Save => idle,
            Folder => a.workspace.root.is_some(),
            Copy => idle && a.project.db.is_some(),
            TemplateIn | ProfileIn => idle,
            TemplateOut => a.project.template.is_some(),
            ProfileOut => true,
            BackupIn | BackupOut => a.backup_free(),
            Csv => !a.project.reviews.is_empty() && a.can_export(),
        }
    }
    fn run(self, a: &mut App, ctx: &egui::Context) {
        use Command::*;
        if !self.available(a) {
            a.message = "Polecenie jest teraz niedostępne.".into();
            return;
        }
        match self {
            New => a.action(|s| s.create(None)),
            Folder => {
                a.show_rail(ctx);
                a.start_folder();
            }
            Import => a.action(App::open_dialog),
            Save => a.action(App::save_project),
            Copy => a.action(App::copy_project),
            TemplateIn => a.action(App::import_template),
            TemplateOut => a.action(App::export_template),
            ProfileIn => a.action(App::import_profile),
            ProfileOut => a.action(App::export_profile),
            BackupIn | BackupOut => {
                a.settings = true;
                a.section = settings::Section::Copies;
                a.backup_dialog(ctx, self == BackupOut);
            }
            Csv => a.action(App::csv),
        }
        ctx.request_repaint();
    }
}
struct Hit {
    label: String,
    kind: Kind,
    target: Target,
}

fn base(c: char) -> char {
    match c {
        'ą' => 'a',
        'ć' => 'c',
        'ę' => 'e',
        'ł' => 'l',
        'ń' => 'n',
        'ó' => 'o',
        'ś' => 's',
        'ź' | 'ż' => 'z',
        _ => c,
    }
}
pub(super) fn fold(s: &str) -> String {
    s.chars().flat_map(char::to_lowercase).map(base).collect()
}
fn alphabet(s: &str) -> Vec<u32> {
    s.chars()
        .flat_map(char::to_lowercase)
        .map(|c| {
            base(c) as u32 * 3
                + if c == 'ż' {
                    2
                } else {
                    u32::from(c != base(c))
                }
        })
        .collect()
}
fn query_parts(query: &str) -> (Option<Scope>, &str) {
    let mut scope = None;
    let mut rest = query.trim();
    while let Some((prefix, tail)) = rest.split_once(':') {
        let Some(next) = Scope::parse(prefix) else {
            break;
        };
        if scope.is_some() && next.parent() != scope {
            break;
        }
        scope = Some(next);
        rest = tail.trim();
    }
    (scope, rest)
}

pub(super) const HINT: &str = "Szukaj w aplikacji";
const ROW: f32 = 34.;
const FIELD_TEXT_X: f32 = 32.;
const RESULT_PADDING: f32 = 12.;
const INDENT: f32 = FIELD_TEXT_X - RESULT_PADDING;

pub(super) fn paint_field(ui: &Ui, p: Palette, r: egui::Rect, focus: bool) {
    ui.painter().rect(
        r,
        7.,
        p.bg,
        Stroke::new(1., if focus { p.accent2 } else { p.border }),
        egui::StrokeKind::Inside,
    );
    chrome::draw(
        ui,
        chrome::Icon::Search,
        r.left_center() + vec2(16., 0.),
        p.muted,
    );
}

// Wspólny kontur pola i węższej listy. Środek wachlarza leży w części
// wspólnej obu kolumn, dzięki czemu wklęsły łuk nie zakrywa menu.
fn search_outline(top: egui::Rect, height: f32, indent: f32, p: Palette, t: f32) -> egui::Shape {
    let fill = p.surface.gamma_multiply(t);
    let pen = Stroke::new(1., p.border.gamma_multiply(t));
    if height < 1. {
        return egui::Shape::Vec(vec![
            egui::Shape::rect_filled(top, 12., fill),
            egui::Shape::rect_stroke(top, 12., pen, egui::StrokeKind::Inside),
        ]);
    }
    let (x, y, right, join) = (top.left(), top.top(), top.right(), top.bottom());
    let bottom = join + height;
    let left = x + indent;
    let r = 12.;
    let inner = (height / 2.).min(indent - r);
    let foot = (height / 2.).min(r);
    let mut points = Vec::with_capacity(42);
    let mut arc = |cx: f32, cy: f32, radius: f32, quadrant: f32, direction: f32| {
        for i in 0..=6 {
            let angle = (quadrant + direction * (i as f32 / 6.)) * std::f32::consts::FRAC_PI_2;
            let (sin, cos) = angle.sin_cos();
            points.push(egui::pos2(cx + radius * cos, cy + radius * sin));
        }
    };
    arc(x + r, y + r, r, 2., 1.);
    arc(right - r, y + r, r, 3., 1.);
    arc(right - r, bottom - r, r, 0., 1.);
    arc(left + foot, bottom - foot, foot, 1., 1.);
    arc(left - inner, join + inner, inner, 0., -1.);
    arc(x + r, join - r, r, 1., 1.);
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(top.center(), fill);
    let n = points.len() as u32;
    for &pos in &points {
        mesh.colored_vertex(pos, fill);
    }
    for i in 0..n {
        mesh.add_triangle(0, i + 1, (i + 1) % n + 1);
    }
    egui::Shape::Vec(vec![
        egui::Shape::mesh(mesh),
        egui::Shape::closed_line(points, pen),
    ])
}

pub(super) struct Search {
    progress: f32,
    reset_scroll: bool,
    scroll_y: f32,
    keyboard: bool,
    closing: bool,
    target: Option<Target>,
    hits: Vec<Hit>,
    pub(super) dirty: bool,
    query: String,
    index: usize,
    focus: bool,
    paths: BTreeMap<PathBuf, bool>,
    pending: Option<crossbeam_channel::Receiver<(PathBuf, bool)>>,
}

impl Search {
    fn results(&self, app: &App) -> Vec<Hit> {
        use Scope::*;
        let (scope, phrase) = query_parts(&self.query);
        let q = fold(phrase);
        let words = q.split_whitespace().collect::<Vec<_>>();
        let matches = |s: &str| words.iter().all(|word| s.contains(word));
        let mut hits = Vec::new();
        let mut push = |kind, label: String, target| {
            hits.push(Hit {
                kind,
                label,
                target,
            })
        };
        for v in Scope::all() {
            if scope.is_some() && v.parent() != scope {
                continue;
            }
            if scope.is_none() && words.is_empty() && v.parent().is_some() {
                continue;
            }
            let parent = v.parent().map(Scope::name).unwrap_or_default();
            if matches(&fold(&format!("{} {} {}", v.name(), parent, v.aliases()))) {
                push(Kind::View, v.name().into(), Target::Scope(v));
            }
        }
        if let Some(v) = scope {
            if matches(&fold(&format!("otwórz widok {} {}", v.name(), v.aliases()))) {
                push(Kind::Open, v.name().to_owned(), Target::Open(v));
            }
        } else if words.is_empty() {
            hits.sort_by_cached_key(|h| alphabet(&h.label));
            return hits;
        }
        for (page, cmd, name, aliases) in [
            (
                Projects,
                Command::New,
                "Nowy projekt",
                "utwórz dodaj ctrl n",
            ),
            (
                Projects,
                Command::Folder,
                "Nowy folder",
                "utwórz katalog dodaj",
            ),
            (
                Projects,
                Command::Import,
                "Importuj projekt",
                "otwórz plik nexora import ctrl o",
            ),
            (Projects, Command::Save, "Zapisz projekt", "zapis ctrl s"),
            (
                Projects,
                Command::Copy,
                "Zapisz kopię projektu",
                "duplikuj jako",
            ),
            (
                Projects,
                Command::TemplateIn,
                "Importuj szablon projektu",
                "wczytaj json",
            ),
            (
                Projects,
                Command::TemplateOut,
                "Eksportuj szablon projektu",
                "zapisz json",
            ),
            (
                Scan,
                Command::ProfileIn,
                "Importuj profil skanu",
                "wczytaj json",
            ),
            (
                Scan,
                Command::ProfileOut,
                "Eksportuj profil skanu",
                "zapisz json",
            ),
            (
                Settings,
                Command::BackupIn,
                "Importuj kopię zapasową",
                "backup przywróć odtwórz nxbak",
            ),
            (
                Settings,
                Command::BackupOut,
                "Eksportuj kopię zapasową",
                "backup zapisz nxbak",
            ),
            (
                Network,
                Command::Csv,
                "Eksportuj hosty do CSV",
                "zapisz sieć lista",
            ),
        ] {
            if (scope.is_none()
                || scope == Some(page)
                || scope == Some(Options) && page == Scan
                || scope == Some(Hosts) && page == Network)
                && cmd.available(app)
                && matches(&fold(&format!("{name} {aliases}")))
            {
                push(Kind::Command, name.into(), Target::Command(cmd));
            }
        }
        for (page, name, aliases) in [
            (
                Scan,
                "Połączenie",
                "interfejsy karty sieciowe mac brama dns",
            ),
            (Scan, "Zakres adresów", "maska cidr od do adresy ip"),
            (Scan, "Segment", "segmenty vlan"),
            (Options, "Profil skanu", "porty tcp limity pakiety hosty"),
            (Options, "Opcje dodatkowe", "snmp separacja internet"),
            (Options, "Zapytania do sterowników OT", "modbus protokoły"),
            (
                Settings,
                "Kopie zapasowe",
                "backup eksport import przywróć rotacja",
            ),
            (Help, "Skróty klawiszowe", "klawiatura"),
            (Help, "O programie", "licencje"),
            (Settings, "Hasła i PIN", "hasło kod blokada bezczynność"),
            (Settings, "Język interfejsu", "polski english"),
            (Settings, "Wygląd", "motyw ciemny jasny kontrast"),
            (Settings, "Powiadomienia", "koniec skanu"),
            (Settings, "Wykonawca raportów", "imię firma"),
            (Settings, "Logo firmy w raporcie", "png jpeg"),
        ] {
            if (scope == Some(page)
                || scope == Some(Scan) && page == Options
                || scope.is_none() && matches!(page, Settings | Help))
                && matches(&fold(&format!("{name} {aliases}")))
            {
                push(Kind::Section, name.into(), Target::Section(page, name));
            }
        }
        if matches!(scope, None | Some(Projects)) {
            for (path, dir) in &self.paths {
                let relative = path
                    .strip_prefix(app.workspace.root.as_deref().unwrap_or(Path::new("")))
                    .unwrap_or(path);
                let name = if *dir {
                    relative.to_owned()
                } else {
                    relative.with_extension("")
                };
                let label = name.display().to_string();
                if matches(&fold(&label)) {
                    if *dir {
                        push(Kind::Folder, label, Target::Folder(path.clone()));
                    } else {
                        push(Kind::Project, label, Target::Project(path.clone()));
                    }
                }
            }
        }
        if matches!(scope, None | Some(Network | Hosts | Map | Card(_))) {
            for row in &app.rows {
                let found = words.is_empty()
                    || matches(&row.search)
                    || (!row.search.is_ascii() && matches(&fold(&row.search)));
                if found {
                    push(
                        Kind::Host,
                        format!("{}  ·  {}", workspace::host_label(row), row.fields[4]),
                        Target::Host(row.h.id, scope.unwrap_or(Hosts)),
                    );
                }
            }
        }
        if matches!(scope, None | Some(Network | Zones)) {
            for segment in &app.project.segments {
                let label = format!(
                    "{}  ·  {} {}",
                    segment.name,
                    segment.kind.label_pl(),
                    segment.vlan.map(|v| v.to_string()).unwrap_or_default()
                );
                if matches(&fold(&format!("{label} {}", segment.ranges.join(" ")))) {
                    push(
                        Kind::Segment,
                        label,
                        Target::Segment(segment.id, segment.name.clone()),
                    );
                }
            }
        }
        if matches!(scope, None | Some(Reviews | History | Tab(_))) {
            let tab = if let Some(Tab(tab)) = scope {
                Some(tab)
            } else {
                None
            };
            for (n, r) in app.project.reviews.iter().enumerate() {
                let label = format!(
                    "{}  ·  {}  ·  {} hostów",
                    crate::domain::local(r.scan.started),
                    r.scan.profile,
                    r.hosts.len()
                );
                if matches(&fold(&label)) {
                    push(Kind::Review, label, Target::Review(n, tab));
                }
            }
        }
        if matches!(scope, Some(Reviews | Tab(ReviewTab::Actions)) | None) {
            for a in &app.project.actions.items {
                if matches(&fold(&format!(
                    "{} {} {} {} {}",
                    a.title,
                    a.owner,
                    a.note,
                    a.due,
                    a.status.label()
                ))) {
                    push(Kind::Action, a.title.clone(), Target::Action(a.id));
                }
            }
        }
        if matches!(scope, Some(Reviews | Tab(ReviewTab::Findings)) | None)
            && let Some(((scan, _, _), findings)) = &app.audit.cache
            && app
                .project
                .reviews
                .get(app.current)
                .is_some_and(|r| r.scan.id == *scan)
        {
            let names = app
                .rows
                .iter()
                .map(|r| (r.h.id, workspace::host_label(r)))
                .collect::<BTreeMap<_, _>>();
            for f in findings {
                let host = names.get(&f.host).map(String::as_str).unwrap_or_default();
                if matches(&fold(&format!(
                    "{} {} {} {} {}",
                    f.title,
                    host,
                    f.rule,
                    f.severity.label(),
                    f.evidence
                ))) {
                    push(
                        Kind::Finding,
                        format!("{}  ·  {}", f.title, host),
                        Target::Finding(f.key()),
                    );
                }
            }
        }
        hits.sort_by_cached_key(|h| (h.kind, alphabet(&h.label)));
        hits
    }

    fn set_scope(&mut self, ctx: &egui::Context, id: egui::Id, scope: Scope) {
        self.query = format!("{}: ", scope.name());
        self.index = 0;
        self.dirty = true;
        self.reset_scroll = true;
        let mut state = egui::text_edit::TextEditState::load(ctx, id).unwrap_or_default();
        let cursor = egui::text::CCursor::new(self.query.chars().count());
        state
            .cursor
            .set_char_range(Some(egui::text::CCursorRange::one(cursor)));
        state.store(ctx, id);
        ctx.memory_mut(|m| m.request_focus(id));
        ctx.request_repaint();
    }
}

impl App {
    pub(super) fn reveal_search_result(&mut self, ui: &Ui, label: &str) {
        if self.search_reveal.as_deref() == Some(label) {
            let rect = egui::Rect::from_min_size(
                ui.next_widget_position(),
                vec2(ui.available_width(), 28.),
            );
            ui.scroll_to_rect(rect, Some(Align::Min));
            ui.painter()
                .rect_filled(rect, 5., self.p.accent.gamma_multiply(0.16));
            self.search_reveal = None;
        }
    }
    pub(super) fn open_search(&mut self) {
        let paths = self
            .workspace
            .pinned
            .iter()
            .chain(&self.workspace.recent)
            .cloned()
            .map(|p| (p, false))
            .collect();
        let pending = self.workspace.root.clone().map(|root| {
            let (send, recv) = crossbeam_channel::bounded(256);
            std::thread::spawn(move || {
                let mut stack = vec![root];
                while let Some(dir) = stack.pop() {
                    let Ok(entries) = workspace::children(&dir) else {
                        continue;
                    };
                    for (path, folder) in entries {
                        if folder {
                            stack.push(path.clone());
                        }
                        if send.send((path, folder)).is_err() {
                            return;
                        }
                    }
                }
            });
            recv
        });
        self.search = Some(Search {
            progress: 0.,
            reset_scroll: true,
            scroll_y: 0.,
            keyboard: true,
            closing: false,
            target: None,
            hits: Vec::new(),
            dirty: true,
            query: String::new(),
            index: 0,
            focus: true,
            paths,
            pending,
        });
    }
    fn visit_result(&mut self, target: Target) {
        use Scope::*;
        match target {
            Target::Command(_) | Target::Scope(_) => unreachable!("Zakres zmienia treść pola"),
            Target::Open(scope) => match scope {
                Scan | Options => {
                    self.jump(0);
                    self.scan_options = scope == Options;
                }
                Network | Hosts | Map | Zones | Card(_) => {
                    self.jump(1);
                    self.view = match scope {
                        Map => View::L2,
                        Zones => View::Zones,
                        _ => View::L3,
                    };
                    if let Card(tab) = scope
                        && let Some(row) = self.rows.first()
                    {
                        self.table_state.focus(row.h.id);
                        self.table_state.tab = tab;
                    }
                }
                Reviews | History | Tab(_) => {
                    self.jump(2);
                    self.review_panel = scope == History;
                    let tab = if let Tab(tab) = scope {
                        tab
                    } else {
                        ReviewTab::Summary
                    };
                    self.workspace.review_tab = tab;
                    self.workspace.reports = tab == ReviewTab::Reports;
                }
                Projects => self.jump(workspace::PROJECTS),
                Settings => self.settings = true,
                Help => self.help = true,
            },
            Target::Section(page, label) => {
                self.visit_result(Target::Open(page));
                if page == Settings || page == Help {
                    self.section = settings::Section::for_label(label);
                    self.search_reveal = None;
                    return;
                }
                if page == Scan && self.wizard_visible() {
                    self.wizard.step = 1;
                }
                self.search_reveal = Some(label.into());
            }
            Target::Action(id) => {
                self.visit_result(Target::Open(Tab(ReviewTab::Actions)));
                self.search_reveal = Some(id.to_string());
            }
            Target::Finding(key) => {
                self.visit_result(Target::Open(Tab(ReviewTab::Findings)));
                self.audit.only = None;
                self.audit.resolved = true;
                self.audit.open = Some(key.clone());
                self.search_reveal = Some(key);
            }
            Target::Host(id, Map) => {
                self.jump(1);
                self.focus_map_result(id);
            }
            Target::Host(id, scope) => {
                self.navigate((1, Some(id)), true);
                if let Card(n) = scope {
                    self.table_state.tab = n;
                }
            }
            Target::Segment(id, name) => {
                self.jump(1);
                self.view = View::L3;
                self.filters.clear();
                self.filters.only_segment(id, name);
            }
            Target::Folder(path) => {
                self.wide = true;
                self.workspace.reveal_folder(path);
            }
            Target::Project(path) => {
                if path == self.project.path {
                    self.jump(usize::from(!self.project.reviews.is_empty()));
                } else if !self.busy() && self.pending.is_none() {
                    self.action(|s| s.switch_project(path));
                } else {
                    self.message = "Zakończ bieżącą pracę przed zmianą projektu.".into();
                }
            }
            Target::Review(n, tab) => {
                self.jump(2);
                self.workspace.reports = tab == Some(ReviewTab::Reports);
                self.workspace.review_tab = tab.unwrap_or(ReviewTab::Summary);
                self.review_panel = tab.is_none();
                let other = if n == self.current {
                    self.previous.unwrap_or(n)
                } else {
                    self.current
                };
                self.select_pair(other, n);
            }
        }
    }
    pub(super) fn search_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut search) = self.search.take() else {
            return;
        };
        let dt = ctx.input(|i| i.stable_dt).min(0.05);
        let direction = if search.closing { -1. } else { 1. };
        search.progress = (search.progress + direction * dt / 0.16).clamp(0., 1.);
        if search.closing && search.progress <= 0. {
            ctx.animate_value_with_time(egui::Id::unique("global-search").with("height"), 0., 0.);
            if let Some(target) = search.target.take() {
                if matches!(target, Target::Folder(_)) {
                    self.show_rail(ctx);
                }
                if let Target::Command(cmd) = target {
                    cmd.run(self, ctx);
                } else {
                    self.visit_result(target);
                }
            }
            return;
        }
        if search.progress < 1. || search.closing {
            ctx.request_repaint();
        }
        if let Some(rx) = &search.pending {
            let needs_paths = !search.query.trim().is_empty()
                && matches!(query_parts(&search.query).0, None | Some(Scope::Projects));
            for _ in 0..512 {
                match rx.try_recv() {
                    Ok((path, dir)) => {
                        let changed = search.paths.insert(path, dir) != Some(dir);
                        search.dirty |= changed && needs_paths;
                    }
                    Err(crossbeam_channel::TryRecvError::Disconnected) => {
                        search.pending = None;
                        break;
                    }
                    Err(_) => break,
                }
            }
            if search.pending.is_some() {
                ctx.request_repaint_after(std::time::Duration::from_millis(40));
            }
        }
        let p = self.p;
        let screen = ctx.content_rect();
        let anchor = self.search_anchor.unwrap_or_else(|| {
            egui::Rect::from_min_size(
                screen.left_top() + vec2(12., 46.),
                vec2(chrome::RAIL - 24., 32.),
            )
        });
        let t = search.progress * search.progress * (3. - 2. * search.progress);
        let width = (anchor.width() * (1. + t)).min(screen.width() - 24.);
        let id = egui::Id::unique("global-search");
        let inset = 7.;
        let pos = anchor.min - vec2(inset, inset);
        let max_height = (screen.bottom() - anchor.bottom() - inset - 8.).max(0.);
        let area = egui::Area::new(id)
            .kind(egui::UiKind::Modal)
            .order(egui::Order::Foreground)
            .sense(egui::Sense::hover())
            .fixed_pos(pos)
            .constrain(false)
            .fade_in(false);
        let frame = Frame::new().inner_margin(Margin::same(7));
        // Przechwyć nawigację przed TextEdit. Strzałki poziome nadal edytują tekst.
        let (up, down, enter) = ctx.input_mut(|i| {
            let none = egui::Modifiers::NONE;
            (
                i.count_and_consume_key(none, Key::ArrowUp),
                i.count_and_consume_key(none, Key::ArrowDown),
                i.consume_key(none, Key::Enter),
            )
        });
        let modal = egui::Modal::new(id)
            .area(area)
            .backdrop_color(C::TRANSPARENT)
            .frame(frame)
            .show(ctx, |ui| {
                ui.set_width(width);
                let background = ui.painter().add(egui::Shape::Noop);
                ui.spacing_mut().item_spacing.y = 0.;
                let (field, _) =
                    ui.allocate_exact_size(vec2(width, anchor.height()), egui::Sense::hover());
                paint_field(ui, p, field, true);
                let mut edit = field;
                edit.min.x += FIELD_TEXT_X;
                edit.max.x -= 10.;
                let input = ui.put(
                    edit,
                    egui::TextEdit::singleline(&mut search.query)
                        .id(id.with("query"))
                        .frame(Frame::NONE)
                        .margin(Margin::ZERO)
                        .font(FontId::proportional(theme::UI_TEXT))
                        .text_color(p.text)
                        .hint_text(Text::new(HINT).size(theme::UI_TEXT).color(p.text))
                        .align(egui::Align2::LEFT_CENTER)
                        .desired_width(edit.width())
                        .min_size(edit.size())
                        .interactive(!search.closing),
                );
                let opening = std::mem::take(&mut search.focus);
                if opening || (!search.closing && !input.has_focus()) {
                    input.request_focus();
                }
                let mut reveal = input.changed();
                if reveal {
                    search.index = 0;
                    search.reset_scroll = true;
                    search.dirty = true;
                }
                if search.dirty && !search.closing {
                    let previous = (!reveal && !search.reset_scroll)
                        .then(|| search.hits.get(search.index).map(|h| h.target.clone()))
                        .flatten();
                    search.hits = search.results(self);
                    if let Some(previous) = previous
                        && let Some(n) = search.hits.iter().position(|h| h.target == previous)
                    {
                        reveal |= search.index != n;
                        search.index = n;
                    }
                    search.dirty = false;
                }
                let last = search.hits.len().saturating_sub(1);
                search.index = search.index.min(last);
                if !opening && !search.closing {
                    search.index = search
                        .index
                        .saturating_sub(up)
                        .saturating_add(down)
                        .min(last);
                    reveal |= up + down > 0;
                    if enter {
                        search.target = search.hits.get(search.index).map(|h| h.target.clone());
                    }
                }
                let desired = if search.closing {
                    0.
                } else {
                    (6. + ROW * search.hits.len().max(1) as f32).min(max_height)
                };
                if opening {
                    ctx.animate_value_with_time(id.with("height"), 0., 0.);
                }
                let height = ctx
                    .animate_value_with_time(id.with("height"), desired, 0.13)
                    .min(max_height);
                let indent = INDENT;
                let top = field.expand(inset);
                ui.painter()
                    .set(background, search_outline(top, height, indent, p, t));
                if height <= 0. {
                    return;
                }
                let (mut list_rect, _) =
                    ui.allocate_exact_size(vec2(width, height), egui::Sense::hover());
                list_rect.min.x += indent;
                if height <= 6. {
                    return;
                }
                list_rect.min.y += 6.;
                let mut list_ui = ui.new_child(egui::UiBuilder::new().max_rect(list_rect));
                list_ui.shrink_clip_rect(list_rect);
                list_ui.multiply_opacity(t);
                if search.closing {
                    list_ui.disable();
                }
                if search.hits.is_empty() {
                    let message = if search.pending.is_some()
                        && matches!(query_parts(&search.query).0, None | Some(Scope::Projects))
                    {
                        "Wyszukiwanie…"
                    } else {
                        "Nie znaleziono wyników"
                    };
                    list_ui.painter().text(
                        list_rect.left_top() + vec2(RESULT_PADDING, ROW / 2.),
                        egui::Align2::LEFT_CENTER,
                        message,
                        FontId::proportional(theme::UI_TEXT),
                        p.muted,
                    );
                    return;
                }
                workspace::list_scroll_style(&mut list_ui, p);
                let mut list = egui::ScrollArea::vertical()
                    .id_salt("search-results")
                    .min_scrolled_height(0.)
                    .auto_shrink([false, false])
                    .max_height(list_rect.height());
                let reset = std::mem::take(&mut search.reset_scroll);
                if reveal || reset {
                    search.keyboard = true;
                    // Przesuń listę tylko o tyle, ile potrzeba do odsłonięcia całego wiersza.
                    // Ogranicz przesunięcie przed rysowaniem, także przy powtarzaniu klawisza.
                    let h = list_rect.height();
                    let previous = if reset { 0. } else { search.scroll_y };
                    let offset =
                        ScrollArea::reveal(previous, search.index, ROW, h, search.hits.len());
                    list = list.vertical_scroll_offset(offset);
                } else if ui.input(|i| {
                    i.pointer.delta() != egui::Vec2::ZERO
                        || i.pointer.any_pressed()
                        || i.events
                            .iter()
                            .any(|e| matches!(e, egui::Event::MouseWheel { .. }))
                }) {
                    search.keyboard = false;
                }
                let output = list.show_rows(&mut list_ui, ROW, search.hits.len(), |ui, range| {
                    let pointed = if !search.keyboard && ui.rect_contains_pointer(ui.max_rect()) {
                        ui.input(|i| i.pointer.hover_pos())
                            .map(|pos| range.start + ((pos.y - ui.max_rect().top()) / ROW) as usize)
                            .filter(|n| range.contains(n))
                    } else {
                        None
                    };
                    let highlighted = pointed.unwrap_or(search.index);
                    for n in range {
                        let hit = &search.hits[n];
                        let (rect, r) = ui.allocate_exact_size(
                            vec2(ui.available_width(), ROW),
                            egui::Sense::click(),
                        );
                        // Jeden prostokąt zaznaczenia. Poprzednie wiersze nie wygaszają się niezależnie.
                        if n == highlighted {
                            ui.painter()
                                .rect_filled(rect.shrink2(vec2(0., 1.)), 6., p.raised);
                        }
                        let group = ui.painter().text(
                            rect.right_center() - vec2(10., 0.),
                            egui::Align2::RIGHT_CENTER,
                            hit.kind.label(),
                            FontId::proportional(theme::UI_TEXT),
                            p.muted,
                        );
                        let mut label = rect;
                        label.min.x += RESULT_PADDING;
                        label.max.x = group.left() - 6.;
                        let bounds = workspace::faded_label(
                            &ui.painter().with_clip_rect(label.intersect(ui.clip_rect())),
                            label.left_center(),
                            &hit.label,
                            p.text,
                            false,
                        );
                        let clipped = bounds.right() > label.right() - 30.;
                        if r.clicked() {
                            search.target = Some(hit.target.clone());
                        }
                        let r = r.on_hover_cursor(egui::CursorIcon::PointingHand);
                        if clipped && pointed == Some(n) {
                            r.on_hover_text(&hit.label);
                        }
                    }
                });
                search.scroll_y = output.state.clamped_offset().y;
            });
        if let Some(Target::Scope(scope)) = search.target {
            search.target = None;
            search.set_scope(ctx, id.with("query"), scope);
        }
        if !search.closing && (modal.should_close() || search.target.is_some()) {
            search.closing = true;
            search.pending = None;
            ctx.memory_mut(|m| m.surrender_focus(id.with("query")));
            ctx.request_repaint();
        }
        self.search = Some(search);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn search_grows_from_button_and_clamps_results_to_window() -> Result<()> {
        use egui::{Event, Rect, Shape};
        let ctx = egui::Context::default();
        let mut a = App::default();
        a.show_sample()?;
        a.set_mode(&ctx, Mode::Dark);
        let frame = |app: &mut App, events| {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(1040., 640.))),
                    events,
                    ..Default::default()
                },
                |ui| app.shell(ui),
            );
            out.textures_delta.clear();
            out.shapes
        };
        let key = |key| Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Default::default(),
        };
        frame(&mut a, vec![]);
        let button = a.search_anchor.unwrap();
        let pos = button.center();
        for pressed in [true, false] {
            frame(
                &mut a,
                vec![
                    Event::PointerMoved(pos),
                    Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: Default::default(),
                    },
                ],
            );
        }
        let p = a.p;
        let measure = |app: &mut App| {
            let out = frame(app, vec![]);
            let field = out
                .iter()
                .rev()
                .find_map(|s| match &s.shape {
                    Shape::Rect(r)
                        if r.fill == p.bg
                            && r.stroke.color == p.accent2
                            && (r.rect.height() - 32.).abs() < 1. =>
                    {
                        Some(r.rect)
                    }
                    _ => None,
                })
                .expect("pole wyszukiwania");
            let container = out
                .iter()
                .rev()
                .find_map(|s| match &s.shape {
                    Shape::Vec(shapes)
                        if shapes.len() == 2 && matches!(&shapes[0], Shape::Mesh(_)) =>
                    {
                        let bounds = shapes[0].visual_bounding_rect();
                        ((bounds.left() - button.left() + 7.).abs() < 1.).then_some(bounds)
                    }
                    _ => None,
                })
                .expect("kontener");
            assert!(
                field.left_top().distance(button.left_top()) < 1.,
                "{button:?} {field:?}"
            );
            assert!(container.bottom() <= 640. && container.contains_rect(field));
            (field, container)
        };
        for _ in 0..2 {
            frame(&mut a, vec![]);
        }
        let mid = measure(&mut a).0;
        assert!(mid.width() > button.width() && mid.width() < 2. * button.width());
        for _ in 0..16 {
            frame(&mut a, vec![]);
        }
        let (field, initial) = measure(&mut a);
        assert!((field.width() - 2. * button.width()).abs() < 1.);
        assert!(
            a.search
                .as_ref()
                .unwrap()
                .hits
                .iter()
                .all(|h| h.kind == Kind::View)
        );
        assert!(initial.height() > 46.);
        frame(&mut a, vec![Event::Text("1".into())]);
        for _ in 0..15 {
            frame(&mut a, vec![]);
        }
        let tall = measure(&mut a).1;
        assert!(a.search.as_ref().unwrap().hits.len() > 18);
        assert!((tall.bottom() - 632.).abs() < 1., "{tall:?}");
        frame(&mut a, vec![key(Key::ArrowDown)]);
        assert_eq!(a.search.as_ref().unwrap().index, 1);
        frame(&mut a, vec![Event::Text("xyzabc".into())]);
        for _ in 0..15 {
            frame(&mut a, vec![]);
        }
        let short = measure(&mut a).1;
        assert!(a.search.as_ref().unwrap().hits.is_empty());
        let empty_frame = frame(&mut a, vec![key(Key::Enter)]);
        assert_eq!(empty_frame.iter().filter(|s|matches!(&s.shape,Shape::Text(t) if t.galley.text()=="Nie znaleziono wyników")).count(),1);
        assert!(!a.search.as_ref().unwrap().closing);
        assert!((short.height() - 46. - ROW - 6.).abs() < 1.);
        frame(&mut a, vec![key(Key::Escape)]);
        for _ in 0..16 {
            frame(&mut a, vec![]);
        }
        assert!(a.search.is_none());
        a.wide = false;
        a.open_search();
        for _ in 0..15 {
            frame(&mut a, vec![]);
        }
        frame(&mut a, vec![Event::Text("opcje skanu".into())]);
        for _ in 0..12 {
            frame(&mut a, vec![]);
        }
        assert_eq!(a.search.as_ref().unwrap().hits.len(), 1);
        frame(&mut a, vec![key(Key::Enter)]);
        for _ in 0..16 {
            frame(&mut a, vec![]);
        }
        assert_eq!(a.search.as_ref().unwrap().query, "Opcje skanu: ");
        frame(&mut a, vec![key(Key::Enter)]);
        for _ in 0..16 {
            frame(&mut a, vec![]);
        }
        assert!(a.search.is_none() && a.scan_options && a.active_section() == 0);
        Ok(())
    }
    #[test]
    fn command_search_respects_context_and_empty_query() -> Result<()> {
        let d = tempfile::tempdir()?;
        let mut a = App::default();
        a.workspace.root = Some(d.path().to_owned());
        a.workspace.init();
        a.open_search();
        let mut search = a.search.take().unwrap();
        assert!(search.results(&a).iter().all(|h| h.kind == Kind::View));
        for (q, cmd) in [
            ("nowy", Command::New),
            ("projekty: fol now", Command::Folder),
            ("otworz", Command::Import),
            ("imp pro", Command::ProfileIn),
            ("importuj", Command::TemplateIn),
            ("ustawienia: imp kop", Command::BackupIn),
            ("eksp kop", Command::BackupOut),
        ] {
            search.query = q.into();
            assert!(
                search
                    .results(&a)
                    .iter()
                    .any(|h| h.target == Target::Command(cmd)),
                "{q}"
            );
        }
        search.query = "sieć: nowy".into();
        assert!(!search.results(&a).iter().any(|h| h.kind == Kind::Command));
        Command::New.run(&mut a, &egui::Context::default());
        assert!(a.transfer.is_some());
        Ok(())
    }
    #[test]
    fn scopes_are_sorted_and_match_fragments_in_any_order() -> Result<()> {
        let mut a = App::default();
        a.show_sample()?;
        a.open_search();
        let mut search = a.search.take().unwrap();
        search
            .paths
            .insert(PathBuf::from("Łódź Zakład.nexora"), false);
        search.paths.insert(PathBuf::from("Zakład 2"), true);
        for v in Scope::all() {
            search.query = format!("{}:", v.name());
            let hits = search.results(&a);
            assert!(
                matches!(hits[0].target,Target::Open(s) if s==v),
                "{}",
                v.name()
            );
            assert_eq!(hits[0].label, v.name());
            assert!(
                hits.windows(2)
                    .all(|pair| (pair[0].kind, alphabet(&pair[0].label))
                        <= (pair[1].kind, alphabet(&pair[1].label)))
            );
        }
        search.query = "siec:".into();
        let hits = search.results(&a);
        assert_eq!(hits[0].label, "Sieć");
        assert!(hits.iter().any(|h| h.label == "Mapa"));
        assert!(hits.iter().any(|h| h.label == "Lista hostów"));
        assert!(hits.iter().any(|h| h.label == "Strefy"));
        assert!(
            hits.iter()
                .all(|h| !matches!(h.kind, Kind::Project | Kind::Folder | Kind::Review))
        );
        search.query = "sieć: host lis".into();
        assert!(search.results(&a).iter().any(|h| h.label == "Lista hostów"));
        search.query = "projekty: zak lod".into();
        let hits = search.results(&a);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].kind == Kind::Project);
        assert_eq!(
            query_parts("Sieć: Lista hostów: 01:23:45"),
            (Some(Scope::Hosts), "01:23:45")
        );
        assert_eq!(query_parts("fe80::a"), (None, "fe80::a"));
        Ok(())
    }

    #[test]
    fn held_arrows_keep_one_highlight_and_align_faded_results() {
        use egui::{Event, Rect, Shape};
        let ctx = egui::Context::default();
        let mut a = App::default();
        a.set_mode(&ctx, Mode::Dark);
        a.open_search();
        let search = a.search.as_mut().unwrap();
        search.pending = None;
        search.paths.clear();
        for n in 0..48 {
            search.paths.insert(
                PathBuf::from(format!(
                    "Projekt {n:02} {}.nexora",
                    "wynik wyszukiwania ".repeat(6)
                )),
                false,
            );
        }
        search.query = "Projekty: ".into();
        let frame = |app: &mut App, events| {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(1040., 640.))),
                    events,
                    ..Default::default()
                },
                |ui| app.shell(ui),
            );
            out.textures_delta.clear();
            out.shapes
        };
        for _ in 0..15 {
            frame(&mut a, vec![]);
        }
        let out = frame(&mut a, vec![Event::PointerMoved(egui::pos2(190., 170.))]);
        let text = |name: &str| {
            out.iter()
                .find_map(|s| match &s.shape {
                    Shape::Text(t) if t.galley.text().starts_with(name) => Some(t),
                    _ => None,
                })
                .unwrap()
        };
        let row = text("Projekt 00");
        assert!((text("Projekty:").pos.x - row.pos.x).abs() < 1.);
        let vertices = &row.galley.rows[0].visuals.mesh.vertices;
        assert_eq!(vertices[0].color.a(), 255);
        assert!(vertices.iter().any(|v| (1..255).contains(&v.color.a())));
        assert_eq!(vertices.last().unwrap().color.a(), 0);
        let hits = &a.search.as_ref().unwrap().hits;
        assert_eq!(hits.iter().filter(|h| h.kind == Kind::Project).count(), 48);
        let last = hits.len() - 1;
        let mut expected = 0usize;
        for key in [Key::ArrowDown, Key::ArrowUp] {
            for step in 0..33 {
                let count = if step % 3 == 0 { 3 } else { 1 };
                let events = (0..count)
                    .map(|_| Event::Key {
                        key,
                        physical_key: None,
                        pressed: true,
                        repeat: step > 0,
                        modifiers: Default::default(),
                    })
                    .collect();
                let out = frame(&mut a, events);
                expected = if key == Key::ArrowDown {
                    (expected + count).min(last)
                } else {
                    expected.saturating_sub(count)
                };
                let search = a.search.as_ref().unwrap();
                assert_eq!(search.index, expected);
                let marks = out
                    .iter()
                    .filter_map(|s| match &s.shape {
                        Shape::Rect(r)
                            if r.fill == a.p.raised
                                && r.rect.width() > 400.
                                && (r.rect.height() - 32.).abs() < 1. =>
                        {
                            Some(r.rect)
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                assert_eq!(marks.len(), 1, "{key:?} {step}");
                let label = &search.hits[expected].label;
                assert!(out.iter().any(|s|matches!(&s.shape,Shape::Text(t) if t.galley.text()==label && marks[0].contains(t.pos) && s.clip_rect.contains_rect(marks[0].shrink2(vec2(150.,1.))))),"{key:?} {step} {expected} {marks:?}");
                if step % 5 == 0 {
                    let y = search.scroll_y;
                    frame(&mut a, vec![]);
                    assert_eq!(a.search.as_ref().unwrap().scroll_y, y);
                }
            }
        }
    }

    #[test]
    fn arrows_keep_caret_and_click_enters_scope() -> Result<()> {
        use egui::{Event, Rect, Shape};
        let ctx = egui::Context::default();
        let mut a = App::default();
        a.show_sample()?;
        a.set_mode(&ctx, Mode::Dark);
        a.open_search();
        let frame = |app: &mut App, events| {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(1366., 768.))),
                    events,
                    ..Default::default()
                },
                |ui| app.shell(ui),
            );
            out.textures_delta.clear();
            out.shapes
        };
        let key = |key| Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Default::default(),
        };
        for _ in 0..15 {
            frame(&mut a, vec![]);
        }
        let pos = frame(&mut a, vec![])
            .iter()
            .rev()
            .find_map(|s| match &s.shape {
                Shape::Text(t) if t.galley.text() == "Sieć" => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap();
        for pressed in [true, false] {
            frame(
                &mut a,
                vec![
                    Event::PointerMoved(pos),
                    Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: Default::default(),
                    },
                ],
            );
        }
        for _ in 0..12 {
            frame(&mut a, vec![]);
        }
        assert_eq!(a.search.as_ref().unwrap().query, "Sieć: ");
        assert_eq!(a.search.as_ref().unwrap().index, 0);
        assert_eq!(a.search.as_ref().unwrap().hits[0].label, "Sieć");
        let caret = || {
            egui::text_edit::TextEditState::load(
                &ctx,
                egui::Id::unique("global-search").with("query"),
            )
            .unwrap()
            .cursor
            .char_range()
            .unwrap()
            .primary
            .index
            .0
        };
        assert_eq!(caret(), 6);
        frame(&mut a, vec![key(Key::ArrowLeft)]);
        assert_eq!(caret(), 5);
        for (k, n) in [(Key::ArrowDown, 1), (Key::ArrowUp, 0)] {
            frame(&mut a, vec![key(k)]);
            assert_eq!(a.search.as_ref().unwrap().index, n);
            assert_eq!(caret(), 5);
        }
        frame(&mut a, vec![Event::Text("x".into())]);
        assert_eq!(a.search.as_ref().unwrap().query, "Sieć:x ");
        frame(&mut a, vec![key(Key::Backspace)]);
        frame(&mut a, vec![key(Key::Enter)]);
        for _ in 0..15 {
            frame(&mut a, vec![]);
        }
        assert!(a.search.is_none() && a.active_section() == 1 && a.view == View::L3);
        Ok(())
    }

    #[test]
    fn search_indexes_folders_and_opens_hosts_without_unlocking_files() -> Result<()> {
        let d = tempfile::tempdir()?;
        let dir = d.path().join("Biuro");
        std::fs::create_dir(&dir)?;
        let file = dir.join("Sieć główna.nexora");
        std::fs::write(&file, "Nie czytaj zawartości")?;
        let mut a = App::default();
        a.workspace.root = Some(d.path().to_owned());
        a.show_sample()?;
        a.open_search();
        let mut search = a.search.take().unwrap();
        search.paths.extend(search.pending.take().unwrap().iter());
        search.query = "biuro główna".into();
        assert!(
            search
                .results(&a)
                .iter()
                .any(|h| matches!(&h.target,Target::Project(p) if p==&file))
        );
        assert!(a.workspace.keys.is_empty());
        search.query = "nie czytaj".into();
        assert!(search.results(&a).is_empty());
        search.query = a.rows[0].fields[1].clone();
        let id = a.rows[0].h.id;
        let found = search
            .results(&a)
            .into_iter()
            .find(|h| matches!(h.target,Target::Host(key,_) if key==id))
            .unwrap();
        a.visit_result(found.target);
        assert!(a.panel_open());
        assert_eq!(a.table_state.selected, Some(id));
        search.query = "przegląd".into();
        assert!(
            search
                .results(&a)
                .iter()
                .any(|h| matches!(h.target, Target::Scope(Scope::Reviews)))
        );
        Ok(())
    }
}
