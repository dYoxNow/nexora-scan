//! Wybór dostępu SNMP do jednego hosta: community (v2c, v1) po kolei, potem v3.
//! Każde zapytanie przechodzi przez `Slot`. Nie zapisuje community ani haseł:
//! wynik wskazuje tylko wersję i numer pozycji z listy (np. „v2c · community #2”).
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use super::api::{NetApi, UdpReply};
use super::plan::{Snmp, SnmpVersion};
use super::probes::Found;
use super::probes::snmpv3::{self, Reply, Session};
use super::probes::udp::{SNMP_SYSTEM, snmp_get, snmp_get_v1, snmp_response, snmp_system};
use super::rate::Slot;
use super::service::UDP_WAIT;
use crate::model::ObservationKey;

const ID: i64 = 0x4e58;

/// Co zadziałało. Do ponownego użycia przy odczycie tablic przełącznika.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Working {
    Community {
        version: SnmpVersion,
        index: usize,
    },
    V3 {
        engine: Vec<u8>,
        boots: u32,
        time: u32,
    },
}

impl Working {
    pub fn label(&self, snmp: &Snmp) -> String {
        match self {
            Working::Community { version, index } => {
                let v = match version {
                    SnmpVersion::V1 => "v1",
                    _ => "v2c",
                };
                format!("{v} · community #{}", index + 1)
            }
            Working::V3 { .. } => format!("v3 · {}", snmp.v3.as_ref().map_or("USM", |c| c.level())),
        }
    }
}

pub struct Outcome {
    pub reply: UdpReply,
    pub found: Option<(Found, bool)>,
    pub working: Option<Working>,
}

fn exchange(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    source: IpAddr,
    target: SocketAddr,
    request: &[u8],
    cancelled: &dyn Fn() -> bool,
) -> Option<UdpReply> {
    if !slot.wait(&[Duration::ZERO]) {
        return None;
    }
    api.udp_exchange(source, target, request, UDP_WAIT, cancelled)
        .ok()
}

pub fn probe(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    source: IpAddr,
    ip: IpAddr,
    snmp: &Snmp,
    cancelled: &dyn Fn() -> bool,
) -> Option<Outcome> {
    let target = SocketAddr::new(ip, 161);
    let mut silent = true;
    for version in &snmp.versions {
        match version {
            SnmpVersion::V1 | SnmpVersion::V2c => {
                for (index, community) in snmp.communities.iter().enumerate() {
                    if cancelled() {
                        return None;
                    }
                    let request = if *version == SnmpVersion::V1 {
                        snmp_get_v1(community.as_bytes(), ID, &SNMP_SYSTEM)
                    } else {
                        snmp_get(community.as_bytes(), ID, &SNMP_SYSTEM)
                    };
                    match exchange(api, slot, source, target, &request, cancelled)? {
                        UdpReply::Unreachable => return Some(closed()),
                        UdpReply::Data(data) => {
                            silent = false;
                            if let Some(found) =
                                snmp_response(&data, ID).and_then(|b| snmp_system(&b))
                            {
                                let working = Working::Community {
                                    version: *version,
                                    index,
                                };
                                return Some(done(data, found, working, snmp));
                            }
                        }
                        UdpReply::Silent => {}
                    }
                }
            }
            SnmpVersion::V3 => {
                let Some(creds) = &snmp.v3 else { continue };
                if creds.validate().is_err() {
                    continue;
                }
                match v3(api, slot, source, target, creds, cancelled)? {
                    V3::Closed => return Some(closed()),
                    V3::Silent => {}
                    V3::Refused => silent = false,
                    V3::Ok(data, found, working) => return Some(done(data, found, working, snmp)),
                }
            }
        }
    }
    Some(Outcome {
        reply: if silent {
            UdpReply::Silent
        } else {
            UdpReply::Data(Vec::new())
        },
        found: None,
        working: None,
    })
}

fn closed() -> Outcome {
    Outcome {
        reply: UdpReply::Unreachable,
        found: None,
        working: None,
    }
}

fn done(data: Vec<u8>, (found, bridge): (Found, bool), working: Working, snmp: &Snmp) -> Outcome {
    let label = working.label(snmp);
    let mut found = found;
    found.detail = found
        .detail
        .replacen("SNMP v2c", &format!("SNMP {label}"), 1);
    found = found.with(ObservationKey::SnmpAccess, label);
    Outcome {
        reply: UdpReply::Data(data),
        found: Some((found, bridge)),
        working: Some(working),
    }
}

enum V3 {
    Closed,
    Silent,
    Refused,
    Ok(Vec<u8>, (Found, bool), Working),
}

fn v3(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    source: IpAddr,
    target: SocketAddr,
    creds: &snmpv3::Credentials,
    cancelled: &dyn Fn() -> bool,
) -> Option<V3> {
    let found = match exchange(api, slot, source, target, &snmpv3::discovery(ID), cancelled)? {
        UdpReply::Unreachable => return Some(V3::Closed),
        UdpReply::Silent => return Some(V3::Silent),
        UdpReply::Data(d) => d,
    };
    let Some((engine, boots, time)) = snmpv3::parse_discovery(&found) else {
        return Some(V3::Refused);
    };
    let mut session = Session::new(creds, &engine, boots, time)?;
    for attempt in 0..2 {
        let request = session.get(ID, &SNMP_SYSTEM)?;
        let UdpReply::Data(data) = exchange(api, slot, source, target, &request, cancelled)? else {
            return Some(V3::Silent);
        };
        match session.parse(&data, ID) {
            Some(Reply::Binds(binds)) => {
                return Some(match snmp_system(&binds) {
                    Some(f) => V3::Ok(
                        data,
                        f,
                        Working::V3 {
                            engine,
                            boots,
                            time,
                        },
                    ),
                    None => V3::Refused,
                });
            }
            Some(Reply::Report {
                report: snmpv3::Report::NotInTimeWindow,
                boots,
                time,
            }) if attempt == 0 => session.resync(boots, time),
            _ => return Some(V3::Refused),
        }
    }
    Some(V3::Refused)
}

/// Sesja v3 do odczytu tablic przełącznika (po udanym odkryciu).
pub fn session(snmp: &Snmp, working: &Working) -> Option<Session> {
    match working {
        Working::V3 {
            engine,
            boots,
            time,
        } => Session::new(snmp.v3.as_ref()?, engine, *boots, *time),
        _ => None,
    }
}
