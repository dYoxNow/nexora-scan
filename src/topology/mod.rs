use crate::domain::*;
use petgraph::Undirected;
use petgraph::stable_graph::{NodeIndex, StableGraph};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
pub mod layout;
pub mod offline;
pub mod presentation;
mod switching;
pub use layout::{Layout, SpatialIndex, positions};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default, PartialOrd, Ord)]
pub enum View {
    #[default]
    L3,
    L2,
    Zones,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Node {
    pub id: Id,
    pub name: String,
    pub role: String,
    pub domain: String,
    pub group: String,
    pub zone: String,
    pub asset: bool,
    pub detail: String,
    pub views: BTreeSet<View>,
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Link {
    pub id: Id,
    pub a: Id,
    pub b: Id,
    pub port_a: String,
    pub port_b: String,
    pub kind: String,
    pub layer: View,
    pub domain: String,
    pub at: Time,
    pub confidence: Strength,
    pub explanation: String,
    pub sources: Ids,
    pub conflicts: Vec<String>,
    pub directed: bool,
    pub details: Fields,
}
impl Link {
    pub fn is_cable(&self) -> bool {
        self.kind == "cable" && self.confidence == Strength::Field
    }
    pub fn label(&self) -> String {
        let s = match (self.port_a.is_empty(), self.port_b.is_empty()) {
            (true, true) => String::new(),
            (false, false) => format!(" · {} ↔ {}", self.port_a, self.port_b),
            _ => format!(" · {}{}", self.port_a, self.port_b),
        };
        format!("{}{s}", self.kind)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Topology {
    pub nodes: IdMap<Node>,
    pub links: Vec<Link>,
    pub warnings: Vec<String>,
}
impl Topology {
    pub fn projection(&self, v: View, domain: &str) -> Self {
        let mut out = self.clone();
        out.nodes.retain(|_, n| {
            (domain.is_empty() || n.domain == domain) && (n.asset || n.views.contains(&v))
        });
        out.links.retain(|l| {
            l.layer == v && out.nodes.contains_key(&l.a) && out.nodes.contains_key(&l.b)
        });
        out
    }
    pub fn graph(&self) -> (StableGraph<Id, usize, Undirected>, BTreeMap<Id, NodeIndex>) {
        let mut g = StableGraph::default();
        let mut map = BTreeMap::new();
        for &id in self.nodes.keys() {
            map.insert(id, g.add_node(id));
        }
        for (i, l) in self.links.iter().enumerate() {
            if let (Some(&a), Some(&b)) = (map.get(&l.a), map.get(&l.b)) {
                g.add_edge(a, b, i);
            }
        }
        (g, map)
    }
    pub fn count(&self, c: Strength) -> usize {
        self.links.iter().filter(|l| l.confidence == c).count()
    }
    pub fn name(&self, id: Id) -> &str {
        self.nodes.get(&id).map_or("?", |n| &n.name)
    }
    pub fn clean(&self) -> bool {
        self.links
            .iter()
            .all(|l| self.nodes.contains_key(&l.a) && self.nodes.contains_key(&l.b))
    }
}

type Aliases = HashMap<(String, String), Id>;
struct Builder<'a> {
    base: Id,
    reg: &'a Register,
    at: Time,
    out: Topology,
    aliases: Aliases,
    ambiguous: BTreeSet<(String, String)>,
}
fn canonical(s: &str) -> String {
    canon_mac(s).unwrap_or_else(|| s.trim().to_owned())
}
impl<'a> Builder<'a> {
    fn node(&mut self, domain: &str, role: &str, key: &str, name: &str, v: View) -> Id {
        let id = stable(self.base, &format!("node/{domain}/{role}/{key}"));
        self.out
            .nodes
            .entry(id)
            .or_insert_with(|| Node {
                id,
                name: name.into(),
                domain: domain.into(),
                role: role.into(),
                ..Default::default()
            })
            .views
            .insert(v);
        id
    }
    fn reference_id(&self, d: &str, s: &str) -> Id {
        let key = canonical(s);
        self.aliases
            .get(&(d.into(), key.clone()))
            .copied()
            .unwrap_or_else(|| stable(self.base, &format!("node/{d}/reference/{key}")))
    }
    fn endpoint(&mut self, d: &str, s: &str, v: View) -> Id {
        let key = canonical(s);
        if let Some(id) = self.aliases.get(&(d.into(), key.clone())) {
            return *id;
        }
        self.node(d, "reference", &key, s, v)
    }
    fn link(&mut self, mut l: Link) {
        if l.a == l.b || l.a.is_nil() || l.b.is_nil() {
            return;
        }
        if l.id.is_nil() {
            l.id = stable(
                self.base,
                &format!(
                    "{}/{}/{}/{}/{}/{}/{:?}",
                    l.domain, l.kind, l.a, l.port_a, l.b, l.port_b, l.sources
                ),
            )
        }
        for id in [l.a, l.b] {
            if let Some(n) = self.out.nodes.get_mut(&id) {
                n.views.insert(l.layer);
            }
        }
        self.out.links.push(l)
    }
    fn assets(&mut self) {
        for a in self.reg.assets.values() {
            let group = ["site", "station", "cabinet"]
                .into_iter()
                .map(|k| a.value(k))
                .filter(|x| !x.is_empty())
                .collect::<Vec<_>>()
                .join(" / ");
            let mut node = Node {
                id: a.id,
                name: a.name().into(),
                domain: a.domain.clone(),
                role: a.value("role").into(),
                asset: true,
                group,
                zone: a.value("zone").into(),
                detail: a.value("ip").into(),
                ..Default::default()
            };
            if node.name.is_empty() {
                node.name = short(a.id)
            }
            if node.role.is_empty() {
                node.role = "Host".into()
            }
            self.out.nodes.insert(a.id, node);
            for key in [
                a.id.to_string(),
                canonical(a.value("chassis")),
                a.value("asset_id").trim().to_owned(),
            ] {
                if key.is_empty() {
                    continue;
                }
                let pair = (a.domain.clone(), key);
                if self.aliases.get(&pair).is_some_and(|&id| id != a.id) {
                    self.ambiguous.insert(pair.clone());
                    self.aliases.remove(&pair);
                    self.out.warnings.push(
                        "Powtarza się identyfikator w domenie. Zweryfikuj powiązania.".into(),
                    );
                } else if !self.ambiguous.contains(&pair) {
                    self.aliases.insert(pair, a.id);
                }
            }
        }
    }
    fn local(&mut self, s: &Local) {
        for a in &s.cards {
            let d = a.net();
            let id = self.node(&d, "Windows", "local", &a.name, View::L3);
            if let Some(n) = self.out.nodes.get_mut(&id) {
                n.detail = a.ips.join(" · ");
            }
            for p in &a.ips {
                if let Some(net) = a.prefix(p.split('/').next().unwrap_or_default()) {
                    let b = self.node(&d, "prefix", &net, &net, View::L3);
                    self.link(Link{a:id,b,kind:"prefix".into(),port_a:p.clone(),domain:d.clone(),at:a.at,layer:View::L3,confidence:Strength::Strong,explanation:"Prefiks przypisany na karcie • GetAdaptersAddresses. Nie określa dostępności usług.".into(),sources:[stable(id,"GetAdaptersAddresses")].into(),..Default::default()});
                }
            }
            for n in s
                .neighbors
                .iter()
                .filter(|n| n.guid == a.guid && n.candidate())
            {
                let b = self.node(
                    &d,
                    "ARP/NDP",
                    &format!("{}|{}", n.ip, n.mac),
                    &n.ip,
                    View::L2,
                );
                if let Some(node) = self.out.nodes.get_mut(&b) {
                    node.detail = format!("{} • {}", n.mac, n.state)
                }
                self.link(Link{a:id,b,kind:"ARP/NDP".into(),layer:View::L2,domain:d.clone(),at:n.at,confidence:Strength::Unknown,directed:true,
                explanation:format!("GetIpNetTable2 • {} → {} • {}. Stan pamięci podręcznej. Możliwe proxy ARP lub adres wirtualny. Port przełącznika nieustalony.",n.ip,n.mac,n.state),sources:[stable(id,"GetIpNetTable2")].into(),..Default::default()});
            }
            for r in s.routes.iter().filter(|r| r.guid == a.guid) {
                let next = if matches!(r.next_hop.as_str(), "0.0.0.0" | "::") {
                    "on-link"
                } else {
                    r.next_hop.as_str()
                };
                let b = self.node(&d, "prefix", &r.prefix, &r.prefix, View::L3);
                let metric = if r.prefix.contains(':') {
                    a.metric6
                } else {
                    a.metric4
                };
                let info = format!(
                    "GetIpForwardTable2 • {} → {} • metryka trasy {} + karty {}. Trasa skonfigurowana, bez potwierdzenia dostępu do Internetu.",
                    r.prefix, next, r.metric, metric
                );

                self.link(Link {
                    a: id,
                    b,
                    port_b: next.into(),
                    kind: "route".into(),
                    layer: View::L3,
                    domain: d.clone(),
                    at: r.at,
                    confidence: Strength::Strong,
                    directed: true,
                    explanation: info,
                    sources: [stable(id, "GetIpForwardTable2")].into(),
                    ..Default::default()
                });
            }
        }
    }
    fn observer(&mut self, r: &Record, layer: View) -> Id {
        let key = format!("{}/{}", r.source.unwrap_or_default(), r.get("interface_id"));
        if let Some(src) = r.source.and_then(|id| self.reg.sources.get(&id))
            && src.kind == "PktMon"
            && src.domain == r.domain
            && !r.get("guid").is_empty()
        {
            let id = stable(self.base, &format!("node/{}/Windows/local", r.domain));
            if self.out.nodes.contains_key(&id) {
                return id;
            }
        }
        let label = r
            .source
            .and_then(|id| self.reg.sources.get(&id))
            .map_or("Punkt obserwacji", |s| &s.name);
        self.node(
            &r.domain,
            "observer",
            &key,
            &format!("{} • {}", label, r.get("interface_id")),
            layer,
        )
    }
    fn documents(&mut self) {
        for r in self.reg.records.values() {
            if r.at > self.at {
                continue;
            }
            if matches!(r.section.as_str(), "lag" | "stack" | "mlag")
                && (r.get("from").is_empty() || r.get("to").is_empty())
            {
                continue;
            }
            let (layer, directed, explanation) = match r.section.as_str() {
                "cable" => (
                    View::L2,
                    false,
                    "Wpis terenowy wymaga daty, końców, oznaczeń portów i zatwierdzenia przez operatora.",
                ),
                "lag" | "stack" | "mlag" => (
                    View::L2,
                    false,
                    "Agregacja lub relacja logiczna. Członkowie fizyczni pozostają odrębni.",
                ),
                _ => continue,
            };
            let from = r.get("from");
            let to = r.get("to");
            if from.is_empty() || to.is_empty() {
                self.out.warnings.push(format!(
                    "{} • niekompletne końcówki w {}",
                    r.section,
                    short(r.id)
                ));
                continue;
            }
            let a = self.endpoint(&r.domain, from, layer);
            let b = self.endpoint(&r.domain, to, layer);
            let ambiguous = [from, to]
                .into_iter()
                .any(|key| self.ambiguous.contains(&(r.domain.clone(), canonical(key))));
            let field = r.section == "cable"
                && !ambiguous
                && r.approved
                && r.at > 0
                && r.at <= self.at
                && !r.get("checked_by").trim().is_empty()
                && date(r.get("checked_on")).is_some_and(|t| t <= self.at)
                && !r.get("port_a").is_empty()
                && !r.get("port_b").is_empty()
                && !r.author.is_empty()
                && evidence_reference(self.reg, r);
            let confidence = if ambiguous {
                Strength::Conflict
            } else if field {
                Strength::Field
            } else if r.section == "cable" {
                Strength::Unknown
            } else if r.approved || r.source.is_some() {
                Strength::Strong
            } else {
                Strength::Probable
            };
            self.link(Link {
                id: r.id,
                a,
                b,
                port_a: r.get("port_a").into(),
                port_b: r.get("port_b").into(),
                kind: r.section.clone(),
                domain: r.domain.clone(),
                layer,
                at: r.at,
                confidence,
                explanation: if ambiguous{
                    "W domenie występują powtórzone identyfikatory urządzenia. Wybierz UUID właściwych końców.".into()
                }else if field {
                    format!(
                        "Kontrola terenowa • {} • {} • {}",
                        r.get("checked_on"),
                        r.get("checked_by"),
                        r.get("evidence")
                    )
                } else {
                    explanation.into()
                },
                directed,
                sources: [r.id]
                    .into_iter()
                    .chain(r.source)
                    .chain(r.refs.iter().copied())
                    .collect(),
                details: r.data.clone(),
                ..Default::default()
            })
        }
    }
    fn flag_conflicts(&mut self) {
        let mut ports: HashMap<(Id, String), BTreeSet<(Id, String)>> = HashMap::new();
        for l in &self.out.links {
            let m = if l.is_cable()
                || matches!(l.kind.as_str(), "LLDP" | "CDP") && l.confidence == Strength::Strong
            {
                &mut ports
            } else {
                continue;
            };
            if !l.port_a.is_empty() {
                m.entry((l.a, l.port_a.clone()))
                    .or_default()
                    .insert((l.b, l.port_b.clone()));
            }
            if !l.port_b.is_empty() {
                m.entry((l.b, l.port_b.clone()))
                    .or_default()
                    .insert((l.a, l.port_a.clone()));
            }
        }
        for l in &mut self.out.links {
            if !(l.layer == View::L2 || matches!(l.kind.as_str(), "LLDP" | "CDP")) {
                continue;
            }
            for (id, port) in [(l.a, &l.port_a), (l.b, &l.port_b)] {
                if port.is_empty() {
                    continue;
                }
                let key = (id, port.clone());
                if ports.get(&key).is_some_and(|ps| ps.len() > 1) {
                    l.conflicts
                        .push(format!("Sprzeczne przypisania portu {port}."));
                    l.confidence = Strength::Conflict
                }
            }
        }
    }
}
pub fn derive(base: Id, reg: &Register, local: &Local, at: Time) -> Topology {
    let mut b = Builder {
        base,
        reg,
        at,
        out: Topology::default(),
        aliases: HashMap::new(),
        ambiguous: BTreeSet::new(),
    };
    b.assets();
    b.local(local);
    b.documents();
    b.switching();
    b.out.links.sort_by_key(|l| l.id);
    b.out.links.dedup_by_key(|l| l.id);
    b.out
}
pub fn date(s: &str) -> Option<Time> {
    let d = time::Date::parse(s, time::macros::format_description!("[year]-[month]-[day]")).ok()?;
    Some(d.midnight().assume_utc().unix_timestamp() * 1000)
}
pub fn evidence_reference(reg: &Register, r: &Record) -> bool {
    let present = |s: &str| !s.trim().is_empty();
    if present(r.get("evidence")) || present(r.get("reference")) {
        return true;
    }
    r.refs.iter().any(|id| {
        *id != r.id
            && (reg.files.get(id).is_some_and(|f| {
                present(&f.description)
                    && ((f.bytes > 0 && f.digest.len() == 64) || present(&f.external))
            }) || reg.records.get(id).is_some_and(|d| {
                d.section == "document"
                    && d.approved
                    && d.get("withdrawn").trim().is_empty()
                    && present(d.get("reference"))
            }))
    })
}
