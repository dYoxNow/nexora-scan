use super::api::{EchoReply, NetApi};
use super::rate::Slot;
use std::{io, net::Ipv4Addr, time::Duration};

pub const TIMEOUT: Duration = Duration::from_secs(1);

pub const SCHEDULE: [Duration; 1] = [Duration::ZERO];

/// Tyle pingów na adres, jak zapytań ARP w sieci lokalnej. Pierwszy ping
/// często ginie, gdy router po drugiej stronie VPN dopiero ustala MAC hosta
/// albo ogranicza ICMP.
pub const ATTEMPTS: u32 = 3;

pub fn probe(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    source: Ipv4Addr,
    target: Ipv4Addr,
) -> Option<io::Result<Option<EchoReply>>> {
    probe_counted(api, slot, source, target, ATTEMPTS).map(|r| r.map(|o| o.map(|(e, _)| e)))
}

/// Jak [`probe`], ale zwraca też numer próby, na którą przyszła odpowiedź.
pub fn probe_counted(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    source: Ipv4Addr,
    target: Ipv4Addr,
    attempts: u32,
) -> Option<io::Result<Option<(EchoReply, u32)>>> {
    for attempt in 1..=attempts {
        if !slot.wait(&SCHEDULE) {
            return None;
        }
        match api.icmp_echo(source, target, TIMEOUT) {
            Ok(None) if attempt < attempts => continue,
            Ok(reply) => return Some(Ok(reply.map(|r| (r, attempt)))),
            Err(e) => return Some(Err(e)),
        }
    }
    Some(Ok(None))
}
