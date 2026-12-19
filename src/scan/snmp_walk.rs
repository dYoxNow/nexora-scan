use std::collections::BTreeMap;
use std::net::IpAddr;

use uuid::Uuid;

use super::oui;
use super::plan::SnmpVersion;
use super::probes::ber;
use super::probes::snmpv3::{Reply, Session};
use super::probes::text;
use super::probes::udp::{Bind, snmp_bulk, snmp_get, snmp_get_v1, snmp_next_v1, snmp_response};
use crate::domain::{Fields, Record, Time};

pub const IF_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1];
pub const IF_PHYS: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 6];
pub const BASE_PORT_IF: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2];
pub const FDB_PORT: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 4, 3, 1, 2];
pub const FDB_STATUS: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 4, 3, 1, 3];
pub const QFDB_PORT: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1, 2];
pub const QFDB_STATUS: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1, 3];
pub const LOC_CHASSIS_TYPE: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 3, 1, 0];
pub const LOC_CHASSIS: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 3, 2, 0];
pub const LOC_PORT_TYPE: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 3, 7, 1, 2];
pub const LOC_PORT: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 3, 7, 1, 3];
pub const REM_CHASSIS_TYPE: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 4];
pub const REM_CHASSIS: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 5];
pub const REM_PORT_TYPE: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 6];
pub const REM_PORT: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 7];
pub const REM_SYS_NAME: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 9];
/// lldpRemManAddrIfSubtype: indeks zawiera adres zarządzania sąsiada.
pub const REM_MAN_ADDR: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 4, 2, 1, 3];
/// ipNetToMediaPhysAddress: tablica ARP przełącznika (ifIndex.a.b.c.d → MAC).
pub const ARP_PHYS: &[u32] = &[1, 3, 6, 1, 2, 1, 4, 22, 1, 2];

/// ifOperStatus, ifHighSpeed (Mb/s), ifAlias.
pub const IF_OPER: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 8];
pub const IF_SPEED: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 15];
pub const IF_ALIAS: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18];
/// dot1qPvid (indeks: port mostu) i dot1qVlanStaticName (indeks: VLAN).
pub const PVID: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 5, 1, 1];
pub const VLAN_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 3, 1, 1];
/// CISCO-CDP-MIB cdpCacheTable: adres, identyfikator urządzenia, port, platforma.
pub const CDP_ADDR: &[u32] = &[1, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1, 4];
pub const CDP_ID: &[u32] = &[1, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1, 6];
pub const CDP_PORT: &[u32] = &[1, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1, 7];
pub const CDP_PLATFORM: &[u32] = &[1, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1, 8];

pub const REQUESTS: usize = 1500;
pub const ROWS: usize = 8192;
const LLDP_TTL: &str = "120";

type Column = BTreeMap<Vec<u32>, Bind>;

/// Sposób dostępu do agenta: community (v1/v2c) albo sesja v3.
pub enum Access<'a> {
    Community {
        version: SnmpVersion,
        community: &'a [u8],
    },
    V3(&'a Session),
}

pub struct Walker<'a> {
    ask: &'a mut dyn FnMut(&[u8]) -> Option<Vec<u8>>,
    access: Access<'a>,
    id: i64,
    left: usize,
}

impl<'a> Walker<'a> {
    pub fn new(community: &'a [u8], ask: &'a mut dyn FnMut(&[u8]) -> Option<Vec<u8>>) -> Self {
        Self::with(
            Access::Community {
                version: SnmpVersion::V2c,
                community,
            },
            ask,
        )
    }

    pub fn with(access: Access<'a>, ask: &'a mut dyn FnMut(&[u8]) -> Option<Vec<u8>>) -> Self {
        Self {
            ask,
            access,
            id: 0x4e59,
            left: REQUESTS,
        }
    }

    fn send(&mut self, bulk: bool, oid: &[u32]) -> Option<Vec<Bind>> {
        if self.left == 0 {
            return None;
        }
        self.left -= 1;
        self.id = self.id.wrapping_add(1) & 0x7fff_ffff;
        let id = self.id;
        let request = match &self.access {
            Access::Community {
                version: SnmpVersion::V1,
                community,
            } => {
                if bulk {
                    snmp_next_v1(community, id, oid)
                } else {
                    snmp_get_v1(community, id, &[oid])
                }
            }
            Access::Community { community, .. } => {
                if bulk {
                    snmp_bulk(community, id, oid)
                } else {
                    snmp_get(community, id, &[oid])
                }
            }
            Access::V3(s) => {
                if bulk {
                    s.bulk(id, oid)?
                } else {
                    s.get(id, &[oid])?
                }
            }
        };
        let reply = (self.ask)(&request)?;
        match &self.access {
            Access::V3(s) => match s.parse(&reply, id)? {
                Reply::Binds(b) => Some(b),
                Reply::Report { .. } => None,
            },
            _ => snmp_response(&reply, id),
        }
    }

    pub fn get(&mut self, oid: &[u32]) -> Option<Bind> {
        self.send(false, oid)?
            .into_iter()
            .find(|b| b.oid == oid && !matches!(b.tag, 0x80..=0x82))
    }

    pub fn column(&mut self, root: &[u32]) -> Column {
        let mut out = Column::new();
        let mut from = root.to_vec();
        while out.len() < ROWS {
            let Some(binds) = self.send(true, &from) else {
                break;
            };
            let mut last = None;
            for b in binds {
                if matches!(b.tag, 0x80..=0x82) || !b.oid.starts_with(root) || b.oid <= from {
                    return out;
                }
                last = Some(b.oid.clone());
                out.insert(b.oid[root.len()..].to_vec(), b);
            }
            match last {
                Some(oid) => from = oid,
                None => break,
            }
        }
        out
    }
}

fn number(b: &Bind) -> Option<u64> {
    matches!(b.tag, 0x02 | 0x41 | 0x42 | 0x43 | 0x47)
        .then(|| ber::uint(&b.value))
        .flatten()
}

fn mac_of(bytes: &[u8]) -> Option<String> {
    <[u8; 6]>::try_from(bytes).ok().map(oui::format_mac)
}

fn printable(bytes: &[u8]) -> String {
    if !bytes.is_empty() && bytes.iter().all(|b| (0x20..0x7f).contains(b)) {
        text(bytes)
    } else {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

pub fn identity(subtype: u64, bytes: &[u8], mac_type: u64, address_type: u64) -> String {
    if subtype == mac_type
        && let Some(m) = mac_of(bytes)
    {
        return m;
    }
    if subtype == address_type && bytes.len() == 5 && bytes[0] == 1 {
        return IpAddr::from([bytes[1], bytes[2], bytes[3], bytes[4]]).to_string();
    }
    printable(bytes)
}

fn chassis(subtype: u64, bytes: &[u8]) -> String {
    identity(subtype, bytes, 4, 5)
}

fn port(subtype: u64, bytes: &[u8]) -> String {
    identity(subtype, bytes, 3, 4)
}

fn mac_index(index: &[u32]) -> Option<String> {
    let bytes = index
        .iter()
        .map(|v| u8::try_from(*v).ok())
        .collect::<Option<Vec<u8>>>()?;
    mac_of(&bytes)
}

fn index_at(index: &[u32], i: usize) -> Option<u32> {
    index.get(i).copied()
}

#[derive(Default)]
pub struct Tables {
    pub chassis: Option<(u64, Vec<u8>)>,
    pub if_name: Column,
    pub if_phys: Column,
    pub base_port: Column,
    pub fdb_port: Column,
    pub fdb_status: Column,
    pub qfdb_port: Column,
    pub qfdb_status: Column,
    pub loc_port_type: Column,
    pub loc_port: Column,
    pub rem_chassis_type: Column,
    pub rem_chassis: Column,
    pub rem_port_type: Column,
    pub rem_port: Column,
    pub rem_sys_name: Column,
    pub rem_man_addr: Column,
    pub arp: Column,
    pub if_oper: Column,
    pub if_speed: Column,
    pub if_alias: Column,
    pub pvid: Column,
    pub vlan_name: Column,
    pub cdp_addr: Column,
    pub cdp_id: Column,
    pub cdp_port: Column,
    pub cdp_platform: Column,
}

impl Tables {
    pub fn read(w: &mut Walker<'_>) -> Self {
        let mut t = Tables::default();
        let kind = w.get(LOC_CHASSIS_TYPE).as_ref().and_then(number);
        if let (Some(kind), Some(id)) = (kind, w.get(LOC_CHASSIS)) {
            t.chassis = Some((kind, id.value));
        }
        t.if_name = w.column(IF_NAME);
        t.if_phys = w.column(IF_PHYS);
        t.base_port = w.column(BASE_PORT_IF);
        t.qfdb_port = w.column(QFDB_PORT);
        if !t.qfdb_port.is_empty() {
            t.qfdb_status = w.column(QFDB_STATUS);
        } else {
            t.fdb_port = w.column(FDB_PORT);
            t.fdb_status = w.column(FDB_STATUS);
        }
        if t.chassis.is_some() {
            t.loc_port_type = w.column(LOC_PORT_TYPE);
            t.loc_port = w.column(LOC_PORT);
            t.rem_chassis_type = w.column(REM_CHASSIS_TYPE);
            t.rem_chassis = w.column(REM_CHASSIS);
            t.rem_port_type = w.column(REM_PORT_TYPE);
            t.rem_port = w.column(REM_PORT);
            if !t.rem_chassis.is_empty() {
                t.rem_sys_name = w.column(REM_SYS_NAME);
                t.rem_man_addr = w.column(REM_MAN_ADDR);
            }
        }
        // Stan portów, VLAN i CDP tylko od urządzenia z tablicami przełącznika.
        if !t.is_empty() {
            t.if_oper = w.column(IF_OPER);
            t.if_speed = w.column(IF_SPEED);
            t.if_alias = w.column(IF_ALIAS);
            t.pvid = w.column(PVID);
            t.vlan_name = w.column(VLAN_NAME);
            t.cdp_id = w.column(CDP_ID);
            if !t.cdp_id.is_empty() {
                t.cdp_addr = w.column(CDP_ADDR);
                t.cdp_port = w.column(CDP_PORT);
                t.cdp_platform = w.column(CDP_PLATFORM);
            }
        }
        // Tablica ARP tylko od przełącznika, który odpowiedział tablicami mostu.
        if !t.is_empty() {
            t.arp = w.column(ARP_PHYS);
        }
        t
    }

    /// Adres IPv4 zarządzania sąsiada LLDP o indeksie `[czas, port, nr]`.
    fn neighbor_address(&self, index: &[u32]) -> Option<IpAddr> {
        self.rem_man_addr.keys().find_map(|k| {
            let (head, rest) = k.split_at_checked(3)?;
            if head != index {
                return None;
            }
            match rest {
                [1, 4, a, b, c, d] => Some(IpAddr::from([
                    u8::try_from(*a).ok()?,
                    u8::try_from(*b).ok()?,
                    u8::try_from(*c).ok()?,
                    u8::try_from(*d).ok()?,
                ])),
                _ => None,
            }
        })
    }

    pub fn is_empty(&self) -> bool {
        self.base_port.is_empty()
            && self.fdb_port.is_empty()
            && self.qfdb_port.is_empty()
            && self.rem_chassis.is_empty()
    }

    pub fn device(&self, name: &str, ip: IpAddr) -> String {
        match &self.chassis {
            Some((kind, bytes)) if !bytes.is_empty() => chassis(*kind, bytes),
            _ if !name.trim().is_empty() => name.trim().to_owned(),
            _ => ip.to_string(),
        }
    }

    pub fn records(&self, device: &str, at: Time) -> Vec<Record> {
        let mut out = Vec::new();
        let mut push = |section: &str, pairs: Vec<(&str, String)>| {
            let mut data = Fields::new();
            data.insert("device".into(), device.to_owned());
            for (k, v) in pairs {
                if !v.is_empty() {
                    data.insert(k.into(), v);
                }
            }
            out.push(Record {
                id: Uuid::new_v4(),
                section: section.into(),
                at,
                data,
                ..Default::default()
            });
        };
        let mut indexes: Vec<&Vec<u32>> = self.if_name.keys().chain(self.if_phys.keys()).collect();
        indexes.sort();
        indexes.dedup();
        for index in indexes {
            let Some(i) = index_at(index, 0) else {
                continue;
            };
            let name = self.if_name.get(index).map(|b| text(&b.value));
            let phys = self.if_phys.get(index).and_then(|b| mac_of(&b.value));
            push(
                "if_mib",
                vec![
                    ("if_index", i.to_string()),
                    ("if_name", name.unwrap_or_else(|| format!("if{i}"))),
                    ("port_mac", phys.unwrap_or_default()),
                    (
                        "if_status",
                        match self.if_oper.get(index).and_then(number) {
                            Some(1) => "up".into(),
                            Some(2) => "down".into(),
                            Some(n) => n.to_string(),
                            None => String::new(),
                        },
                    ),
                    (
                        "speed_mbps",
                        self.if_speed
                            .get(index)
                            .and_then(number)
                            .map(|v| v.to_string())
                            .unwrap_or_default(),
                    ),
                    (
                        "if_alias",
                        self.if_alias
                            .get(index)
                            .map(|b| text(&b.value))
                            .unwrap_or_default(),
                    ),
                ],
            );
        }
        for (index, b) in &self.base_port {
            if let (Some(p), Some(i)) = (index_at(index, 0), number(b)) {
                push(
                    "bridge",
                    vec![
                        ("bridge_port", p.to_string()),
                        ("if_index", i.to_string()),
                        (
                            "pvid",
                            self.pvid
                                .get(index)
                                .and_then(number)
                                .map(|v| v.to_string())
                                .unwrap_or_default(),
                        ),
                    ],
                );
            }
        }
        let fdb = |ports: &Column, status: &Column, vlan: bool| {
            let mut rows = Vec::new();
            for (index, b) in ports {
                let (vid, mac) = if vlan {
                    (
                        index_at(index, 0),
                        mac_index(index.get(1..).unwrap_or_default()),
                    )
                } else {
                    (None, mac_index(index))
                };
                let (Some(mac), Some(p)) = (mac, number(b)) else {
                    continue;
                };
                if p == 0 {
                    continue;
                }
                let state = status
                    .get(index)
                    .and_then(number)
                    .map_or("3".to_owned(), |s| s.to_string());
                rows.push(vec![
                    ("bridge_port", p.to_string()),
                    ("mac", mac),
                    ("vlan", vid.map(|v| v.to_string()).unwrap_or_default()),
                    (
                        "vlan_name",
                        vid.and_then(|v| self.vlan_name.get(&vec![v]))
                            .map(|b| text(&b.value))
                            .unwrap_or_default(),
                    ),
                    ("state", state),
                ]);
            }
            rows
        };
        for row in fdb(&self.fdb_port, &self.fdb_status, false)
            .into_iter()
            .chain(fdb(&self.qfdb_port, &self.qfdb_status, true))
        {
            push("fdb", row);
        }
        if let Some((kind, _)) = &self.chassis {
            for (index, b) in &self.rem_chassis {
                let Some(local) = index_at(index, 1) else {
                    continue;
                };
                let remote_kind = self
                    .rem_chassis_type
                    .get(index)
                    .and_then(number)
                    .unwrap_or(0);
                let to = chassis(remote_kind, &b.value);
                let lp = [local];
                let (port_a_type, port_a) = match (
                    self.loc_port_type.get(&lp[..]).and_then(number),
                    self.loc_port.get(&lp[..]),
                ) {
                    (Some(t), Some(v)) => (t.to_string(), port(t, &v.value)),
                    _ => ("lldp_port".to_owned(), local.to_string()),
                };
                let rt = self.rem_port_type.get(index).and_then(number).unwrap_or(0);
                let port_b = self
                    .rem_port
                    .get(index)
                    .map(|v| port(rt, &v.value))
                    .unwrap_or_default();
                let to_ip = self
                    .neighbor_address(index)
                    .map(|ip| ip.to_string())
                    .unwrap_or_default();
                let to_name = self
                    .rem_sys_name
                    .get(index)
                    .map(|b| text(&b.value))
                    .unwrap_or_default();
                push(
                    "lldp",
                    vec![
                        ("from", device.to_owned()),
                        ("to", to),
                        ("to_ip", to_ip),
                        ("to_name", to_name),
                        ("chassis_a_type", kind.to_string()),
                        ("chassis_b_type", remote_kind.to_string()),
                        ("port_a", port_a),
                        ("port_a_type", port_a_type),
                        ("port_b", port_b),
                        ("port_b_type", rt.to_string()),
                        ("ttl", LLDP_TTL.into()),
                    ],
                );
            }
        }
        {
            let kind = self.chassis.as_ref().map_or(7, |c| c.0);
            for (index, b) in &self.cdp_id {
                let Some(local) = index_at(index, 0) else {
                    continue;
                };
                let lp = [local];
                let port_a = self
                    .if_name
                    .get(&lp[..])
                    .map(|v| text(&v.value))
                    .unwrap_or_else(|| local.to_string());
                let to_ip = self
                    .cdp_addr
                    .get(index)
                    .and_then(|v| <[u8; 4]>::try_from(v.value.as_slice()).ok())
                    .map(|o| IpAddr::from(o).to_string())
                    .unwrap_or_default();
                let to = text(&b.value);
                push(
                    "cdp",
                    vec![
                        ("from", device.to_owned()),
                        ("to", to.clone()),
                        ("to_ip", to_ip),
                        ("to_name", to),
                        (
                            "platform",
                            self.cdp_platform
                                .get(index)
                                .map(|v| text(&v.value))
                                .unwrap_or_default(),
                        ),
                        ("chassis_a_type", kind.to_string()),
                        ("chassis_b_type", "cdp_name".into()),
                        ("port_a", port_a),
                        ("port_a_type", "6".into()),
                        (
                            "port_b",
                            self.cdp_port
                                .get(index)
                                .map(|v| text(&v.value))
                                .unwrap_or_default(),
                        ),
                        ("port_b_type", "6".into()),
                        ("ttl", LLDP_TTL.into()),
                    ],
                );
            }
        }
        for (index, b) in &self.arp {
            let (Some(mac), [_, a, bb, c, d]) = (mac_of(&b.value), index.as_slice()) else {
                continue;
            };
            let Some(ip) = [a, bb, c, d]
                .iter()
                .map(|v| u8::try_from(**v).ok())
                .collect::<Option<Vec<u8>>>()
                .and_then(|o| <[u8; 4]>::try_from(o).ok())
            else {
                continue;
            };
            push(
                "arp",
                vec![("ip", IpAddr::from(ip).to_string()), ("mac", mac)],
            );
        }
        out.retain(|r| r.section != "lldp" || !r.get("to").is_empty());
        out
    }
}

/// VLAN hostów znanych z tablicy ARP przełącznika: z wiersza FDB (802.1Q) albo
/// z natywnego VLAN-u portu, na którym przełącznik widzi adres MAC.
pub fn host_vlans(records: &[Record]) -> Vec<(IpAddr, String)> {
    let pvid: BTreeMap<&str, &str> = records
        .iter()
        .filter(|r| r.section == "bridge" && !r.get("pvid").is_empty())
        .map(|r| (r.get("bridge_port"), r.get("pvid")))
        .collect();
    let mut out = Vec::new();
    for arp in records.iter().filter(|r| r.section == "arp") {
        let Ok(ip) = arp.get("ip").parse::<IpAddr>() else {
            continue;
        };
        let mac = arp.get("mac");
        let vlan = records
            .iter()
            .filter(|r| r.section == "fdb" && r.get("mac").eq_ignore_ascii_case(mac))
            .find_map(|r| {
                let v = r.get("vlan");
                if v.is_empty() {
                    pvid.get(r.get("bridge_port")).map(|v| (*v).to_owned())
                } else {
                    Some(v.to_owned())
                }
            });
        if let Some(v) = vlan {
            out.push((ip, v));
        }
    }
    out
}

#[cfg(test)]
pub mod agent {
    use super::*;
    use crate::scan::probes::ber::Reader;

    pub type Mib = BTreeMap<Vec<u32>, (u8, Vec<u8>)>;

    pub fn oid(text: &str) -> Vec<u32> {
        text.split('.').map(|v| v.parse().unwrap()).collect()
    }

    pub fn answer(mib: &Mib, community: &[u8], request: &[u8]) -> Option<Vec<u8>> {
        let mut msg = Reader::new(Reader::new(request).expect(0x30)?);
        msg.expect(0x02)?;
        if msg.expect(0x04)? != community {
            return None;
        }
        let (tag, body) = msg.read()?;
        let mut pdu = Reader::new(body);
        let id = ber::uint(pdu.expect(0x02)?)? as i64;
        pdu.expect(0x02)?;
        let reps = ber::uint(pdu.expect(0x02)?)? as usize;
        let mut list = Reader::new(pdu.expect(0x30)?);
        let mut binds = Vec::new();
        while let Some(bind) = list.expect(0x30) {
            let start = ber::parse_oid(Reader::new(bind).expect(0x06)?)?;
            match tag {
                0xa0 => {
                    let (t, v) = mib.get(&start).cloned().unwrap_or((0x80, Vec::new()));
                    binds.push((start, t, v));
                }
                0xa5 => {
                    let mut n = 0;
                    for (k, (t, v)) in mib.range(start.clone()..) {
                        if *k == start {
                            continue;
                        }
                        binds.push((k.clone(), *t, v.clone()));
                        n += 1;
                        if n == reps {
                            break;
                        }
                    }
                    if n < reps {
                        binds.push((start, 0x82, Vec::new()));
                    }
                }
                0xa1 => match mib.range(start.clone()..).find(|(k, _)| **k != start) {
                    Some((k, (t, v))) => binds.push((k.clone(), *t, v.clone())),
                    None => binds.push((start, 0x82, Vec::new())),
                },
                _ => return None,
            }
        }
        let binds: Vec<Vec<u8>> = binds
            .into_iter()
            .map(|(o, t, v)| ber::seq(&[ber::oid(&o), ber::tlv(t, &v)]))
            .collect();
        Some(ber::seq(&[
            ber::int(1),
            ber::octets(community),
            ber::tlv(
                0xa2,
                &[ber::int(id), ber::int(0), ber::int(0), ber::seq(&binds)].concat(),
            ),
        ]))
    }

    pub fn put(mib: &mut Mib, base: &[u32], index: &[u32], tag: u8, value: &[u8]) {
        mib.insert([base, index].concat(), (tag, value.to_vec()));
    }

    pub fn int_value(v: u64) -> Vec<u8> {
        let full = ber::int(v as i64);
        full[2..].to_vec()
    }

    pub struct Port<'a> {
        pub index: u32,
        pub name: &'a str,
        pub peer: Option<([u8; 6], &'a str)>,
    }

    /// Wiersz tablicy ARP przełącznika.
    pub fn arp(mib: &mut Mib, ip: [u8; 4], mac: [u8; 6]) {
        let index: Vec<u32> = [1u32].into_iter().chain(ip.map(u32::from)).collect();
        put(mib, ARP_PHYS, &index, 0x04, &mac);
    }

    /// Adres zarządzania i nazwa sąsiada LLDP na porcie `port`.
    pub fn neighbor(mib: &mut Mib, port: u32, ip: [u8; 4], name: &str) {
        let index: Vec<u32> = [0, port, 1, 1, 4]
            .into_iter()
            .chain(ip.map(u32::from))
            .collect();
        put(mib, REM_MAN_ADDR, &index, 0x02, &int_value(2));
        put(mib, REM_SYS_NAME, &[0, port, 1], 0x04, name.as_bytes());
    }

    pub fn switch(chassis: [u8; 6], ports: &[Port<'_>], fdb: &[(u32, [u8; 6])]) -> Mib {
        let mut mib = Mib::new();
        put(&mut mib, LOC_CHASSIS_TYPE, &[], 0x02, &int_value(4));
        put(&mut mib, LOC_CHASSIS, &[], 0x04, &chassis);
        for p in ports {
            let i = [p.index];
            put(&mut mib, IF_NAME, &i, 0x04, p.name.as_bytes());
            put(&mut mib, BASE_PORT_IF, &i, 0x02, &int_value(p.index.into()));
            put(&mut mib, LOC_PORT_TYPE, &i, 0x02, &int_value(5));
            put(&mut mib, LOC_PORT, &i, 0x04, p.name.as_bytes());
            if let Some((peer, peer_port)) = p.peer {
                let r = [0, p.index, 1];
                put(&mut mib, REM_CHASSIS_TYPE, &r, 0x02, &int_value(4));
                put(&mut mib, REM_CHASSIS, &r, 0x04, &peer);
                put(&mut mib, REM_PORT_TYPE, &r, 0x02, &int_value(5));
                put(&mut mib, REM_PORT, &r, 0x04, peer_port.as_bytes());
            }
        }
        for (port, mac) in fdb {
            let index: Vec<u32> = [1u32]
                .into_iter()
                .chain(mac.iter().map(|b| u32::from(*b)))
                .collect();
            put(
                &mut mib,
                QFDB_PORT,
                &index,
                0x02,
                &int_value((*port).into()),
            );
            put(&mut mib, QFDB_STATUS, &index, 0x02, &int_value(3));
        }
        mib
    }
}

#[cfg(test)]
mod tests {
    use super::agent::*;
    use super::*;
    use crate::model::{Confidence, LinkKind, Scan, ScanStatus};
    use crate::topology::offline::from_switches;

    fn read(mib: &Mib) -> (Tables, usize) {
        let mut asked = 0;
        let mut ask = |req: &[u8]| {
            asked += 1;
            answer(mib, b"public", req)
        };
        let t = Tables::read(&mut Walker::new(b"public", &mut ask));
        (t, asked)
    }

    const A: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
    const B: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0b];
    const PC: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];

    #[test]
    fn tables_follow_the_walk_to_the_end_of_each_column() {
        let mut ports: Vec<Port> = Vec::new();
        let names: Vec<String> = (1..=25).map(|i| format!("ge-0/0/{i}")).collect();
        for (i, n) in names.iter().enumerate() {
            ports.push(Port {
                index: i as u32 + 1,
                name: n,
                peer: None,
            });
        }
        let mib = switch(A, &ports, &[(3, PC)]);
        let (t, asked) = read(&mib);
        assert_eq!(t.if_name.len(), 25);
        assert_eq!(t.base_port.len(), 25);
        assert_eq!(t.qfdb_port.len(), 1);
        assert!(t.fdb_port.is_empty());
        assert!(asked < 40, "{asked}");
        let records = t.records(&t.device("", "192.0.2.2".parse().unwrap()), 1000);
        let fdb: Vec<_> = records.iter().filter(|r| r.section == "fdb").collect();
        assert_eq!(fdb.len(), 1);
        assert_eq!(fdb[0].get("device"), "02:00:00:00:00:0A");
        assert_eq!(fdb[0].get("mac"), "00:11:22:33:44:55");
        assert_eq!(fdb[0].get("vlan"), "1");
        assert_eq!(fdb[0].get("bridge_port"), "3");
    }

    #[test]
    fn two_switches_give_a_confirmed_cable_and_a_learned_host() {
        let a = switch(
            A,
            &[
                Port {
                    index: 1,
                    name: "Gi1/0/1",
                    peer: Some((B, "port 24")),
                },
                Port {
                    index: 2,
                    name: "Gi1/0/2",
                    peer: None,
                },
            ],
            &[(1, PC)],
        );
        let b = switch(
            B,
            &[
                Port {
                    index: 24,
                    name: "port 24",
                    peer: Some((A, "Gi1/0/1")),
                },
                Port {
                    index: 5,
                    name: "port 5",
                    peer: None,
                },
            ],
            &[(5, PC)],
        );
        let mut reg = crate::domain::Register::default();
        for mib in [&a, &b] {
            let (t, _) = read(mib);
            let device = t.device("", "192.0.2.2".parse().unwrap());
            for r in t.records(&device, 1000) {
                reg.records.insert(r.id, r);
            }
        }
        let mut scan = Scan::new(1000, ScanStatus::Complete);
        from_switches(&mut scan, &reg, 1000);
        assert!(
            scan.links
                .iter()
                .any(|l| l.kind == LinkKind::Lldp && l.confidence == Confidence::Confirmed),
            "{:?}",
            scan.links
        );
        assert!(
            scan.links
                .iter()
                .any(|l| matches!(l.kind, LinkKind::Fdb | LinkKind::Segment)),
            "{:?}",
            scan.links
        );
    }

    #[test]
    fn port_state_vlans_and_cdp_neighbors_come_from_the_walk() {
        let mut mib = switch(
            A,
            &[
                Port {
                    index: 1,
                    name: "Gi1/0/1",
                    peer: None,
                },
                Port {
                    index: 2,
                    name: "Gi1/0/2",
                    peer: None,
                },
            ],
            &[(2, PC)],
        );
        put(&mut mib, IF_OPER, &[1], 0x02, &int_value(1));
        put(&mut mib, IF_OPER, &[2], 0x02, &int_value(2));
        put(&mut mib, IF_SPEED, &[1], 0x42, &int_value(1000));
        put(&mut mib, IF_ALIAS, &[1], 0x04, b"uplink do rdzenia");
        put(&mut mib, PVID, &[2], 0x42, &int_value(20));
        put(&mut mib, VLAN_NAME, &[20], 0x04, b"OT");
        put(&mut mib, CDP_ID, &[1, 7], 0x04, b"core-sw");
        put(&mut mib, CDP_ADDR, &[1, 7], 0x04, &[192, 0, 2, 9]);
        put(&mut mib, CDP_PORT, &[1, 7], 0x04, b"Te1/1");
        put(&mut mib, CDP_PLATFORM, &[1, 7], 0x04, b"cisco WS-C3850");
        arp(&mut mib, [192, 0, 2, 50], PC);
        let (t, _) = read(&mib);
        let records = t.records(&t.device("", "192.0.2.2".parse().unwrap()), 1000);
        let port = |i: &str| {
            records
                .iter()
                .find(|r| r.section == "if_mib" && r.get("if_index") == i)
                .unwrap()
        };
        assert_eq!(port("1").get("if_status"), "up");
        assert_eq!(port("1").get("speed_mbps"), "1000");
        assert_eq!(port("1").get("if_alias"), "uplink do rdzenia");
        assert_eq!(port("2").get("if_status"), "down");
        let cdp = records.iter().find(|r| r.section == "cdp").unwrap();
        assert_eq!(cdp.get("to"), "core-sw");
        assert_eq!(cdp.get("to_ip"), "192.0.2.9");
        assert_eq!(cdp.get("port_a"), "Gi1/0/1");
        assert_eq!(cdp.get("port_b"), "Te1/1");
        let fdb = records.iter().find(|r| r.section == "fdb").unwrap();
        assert_eq!(fdb.get("vlan_name"), "");
        assert_eq!(
            host_vlans(&records),
            vec![("192.0.2.50".parse().unwrap(), "1".to_owned())]
        );
    }

    #[test]
    fn snmp_v1_walks_with_get_next_only() {
        let mib = switch(
            A,
            &[Port {
                index: 1,
                name: "p1",
                peer: None,
            }],
            &[(1, PC)],
        );
        let mut bulk = 0;
        let mut ask = |req: &[u8]| {
            let mut msg = ber::Reader::new(ber::Reader::new(req).expect(0x30)?);
            assert_eq!(ber::uint(msg.expect(0x02)?), Some(0), "wersja v1");
            msg.expect(0x04)?;
            if msg.read()?.0 == 0xa5 {
                bulk += 1;
            }
            answer(&mib, b"public", req)
        };
        let mut w = Walker::with(
            Access::Community {
                version: SnmpVersion::V1,
                community: b"public",
            },
            &mut ask,
        );
        assert_eq!(w.column(IF_NAME).len(), 1);
        assert!(w.get(LOC_CHASSIS).is_some());
        assert_eq!(bulk, 0);
    }

    #[test]
    fn silence_and_wrong_community_stop_the_walk() {
        let mib = switch(A, &[], &[]);
        let mut asked = 0;
        let mut ask = |req: &[u8]| {
            asked += 1;
            answer(&mib, b"secret", req)
        };
        let t = Tables::read(&mut Walker::new(b"public", &mut ask));
        assert!(t.is_empty());
        assert!(t.chassis.is_none());
        assert!(asked <= 8, "{asked}");
    }

    #[test]
    fn a_looping_agent_cannot_keep_the_walk_going() {
        let mut ask = |req: &[u8]| {
            let mut msg = ber::Reader::new(ber::Reader::new(req).expect(0x30)?);
            msg.expect(0x02)?;
            msg.expect(0x04)?;
            let (_, body) = msg.read()?;
            let id = ber::uint(ber::Reader::new(body).expect(0x02)?)? as i64;
            let bind = ber::seq(&[ber::oid(IF_NAME), ber::tlv(0x04, b"x")]);
            Some(ber::seq(&[
                ber::int(1),
                ber::octets(b"public"),
                ber::tlv(
                    0xa2,
                    &[ber::int(id), ber::int(0), ber::int(0), ber::seq(&[bind])].concat(),
                ),
            ]))
        };
        let mut w = Walker::new(b"public", &mut ask);
        assert!(w.column(IF_NAME).is_empty());
    }

    #[test]
    fn identities_are_printed_like_the_offline_tables() {
        assert_eq!(chassis(4, &A), "02:00:00:00:00:0A");
        assert_eq!(chassis(5, &[1, 192, 0, 2, 7]), "192.0.2.7");
        assert_eq!(port(5, b"Gi1/0/1"), "Gi1/0/1");
        assert_eq!(port(7, &[0, 1]), "0001");
    }
}
