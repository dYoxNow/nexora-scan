use super::{u16_be, u32_be};

pub const A: u16 = 1;
pub const PTR: u16 = 12;
pub const SOA: u16 = 6;
pub const SRV: u16 = 33;
pub const TXT: u16 = 16;
pub const NBSTAT: u16 = 0x21;

pub fn query(id: u16, flags: u16, name: &str, kind: u16, class: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + name.len());
    out.extend(id.to_be_bytes());
    out.extend(flags.to_be_bytes());
    out.extend([0, 1, 0, 0, 0, 0, 0, 0]);
    out.extend(encode(name));
    out.extend(kind.to_be_bytes());
    out.extend(class.to_be_bytes());
    out
}

pub fn encode(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len().min(63) as u8);
        out.extend(&label.as_bytes()[..label.len().min(63)]);
    }
    out.push(0);
    out
}

pub fn name(msg: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut end = None;
    for _ in 0..64 {
        let len = *msg.get(at)?;
        match len {
            0 => {
                return Some((labels.join("."), end.unwrap_or(at + 1)));
            }
            l if l & 0xc0 == 0xc0 => {
                let target = usize::from(u16_be(msg, at)? & 0x3fff);
                end.get_or_insert(at + 2);
                if target >= at {
                    return None;
                }
                at = target;
            }
            l if l < 64 => {
                let label = msg.get(at + 1..at + 1 + usize::from(l))?;
                labels.push(String::from_utf8_lossy(label).into_owned());
                at += 1 + usize::from(l);
            }
            _ => return None,
        }
    }
    None
}

#[derive(Debug)]
pub struct Record<'a> {
    pub name: String,
    pub kind: u16,
    pub data: &'a [u8],
    pub data_at: usize,
}

pub struct Message<'a> {
    pub id: u16,
    pub flags: u16,
    pub records: Vec<Record<'a>>,
}

pub fn parse(msg: &[u8]) -> Option<Message<'_>> {
    let id = u16_be(msg, 0)?;
    let flags = u16_be(msg, 2)?;
    let questions = u16_be(msg, 4)?;
    let total =
        usize::from(u16_be(msg, 6)?) + usize::from(u16_be(msg, 8)?) + usize::from(u16_be(msg, 10)?);
    let mut at = 12;
    for _ in 0..questions {
        at = name(msg, at)?.1 + 4;
    }
    let mut records = Vec::new();
    for _ in 0..total.min(256) {
        let (owner, next) = name(msg, at)?;
        let kind = u16_be(msg, next)?;
        u32_be(msg, next + 4)?;
        let len = usize::from(u16_be(msg, next + 8)?);
        let data_at = next + 10;
        let data = msg.get(data_at..data_at + len)?;
        records.push(Record {
            name: owner,
            kind,
            data,
            data_at,
        });
        at = data_at + len;
    }
    Some(Message { id, flags, records })
}

/// Nazwa odwrotna `d.c.b.a.in-addr.arpa` dla adresu IPv4.
pub fn ptr_name(ip: std::net::Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

/// Zapytanie PTR z bitem „recursion desired”.
pub fn ptr_query(id: u16, ip: std::net::Ipv4Addr) -> Vec<u8> {
    query(id, 0x0100, &ptr_name(ip), PTR, 1)
}

#[derive(Debug, PartialEq, Eq)]
pub enum PtrAnswer {
    Name(String),
    /// NXDOMAIN albo odpowiedź bez rekordu PTR.
    None,
    /// Odpowiedź nie pasuje do zapytania.
    Invalid,
}

/// Odczyt odpowiedzi PTR: identyfikator, bit odpowiedzi, kod RCODE i pierwszy rekord PTR.
pub fn ptr_answer(msg: &[u8], id: u16, ip: std::net::Ipv4Addr) -> PtrAnswer {
    let Some(m) = parse(msg) else {
        return PtrAnswer::Invalid;
    };
    if m.id != id || m.flags & 0x8000 == 0 {
        return PtrAnswer::Invalid;
    }
    if m.flags & 0x000f != 0 {
        return PtrAnswer::None;
    }
    let owner = ptr_name(ip);
    m.records
        .iter()
        .find(|r| r.kind == PTR && r.name.eq_ignore_ascii_case(&owner))
        .and_then(|r| name(msg, r.data_at))
        .map(|(n, _)| n.trim_end_matches('.').to_owned())
        .filter(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_graphic()))
        .map_or(PtrAnswer::None, PtrAnswer::Name)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Odpowiedź PTR z kompresją nazwy (wskaźnik na pytanie i na część nazwy).
    pub(crate) fn ptr_reply(id: u16, ip: std::net::Ipv4Addr, host: &str, rcode: u16) -> Vec<u8> {
        let mut msg = ptr_query(id, ip);
        msg[2..4].copy_from_slice(&(0x8180 | rcode).to_be_bytes());
        if rcode != 0 {
            return msg;
        }
        msg[6..8].copy_from_slice(&1u16.to_be_bytes());
        msg.extend([0xc0, 0x0c]);
        msg.extend(PTR.to_be_bytes());
        msg.extend(1u16.to_be_bytes());
        msg.extend(300u32.to_be_bytes());
        let (label, rest) = host.split_once('.').unwrap_or((host, ""));
        let mut data = vec![label.len() as u8];
        data.extend(label.as_bytes());
        // "rest" points back into the same message when it equals "in-addr.arpa".
        data.extend(encode(rest));
        msg.extend((data.len() as u16).to_be_bytes());
        msg.extend(data);
        msg
    }

    #[test]
    fn ptr_names_and_answers() {
        let ip = std::net::Ipv4Addr::new(10, 1, 2, 3);
        assert_eq!(ptr_name(ip), "3.2.1.10.in-addr.arpa");
        let reply = ptr_reply(77, ip, "plc-01.zaklad.local", 0);
        assert_eq!(
            ptr_answer(&reply, 77, ip),
            PtrAnswer::Name("plc-01.zaklad.local".into())
        );
        assert_eq!(ptr_answer(&reply, 78, ip), PtrAnswer::Invalid);
        assert_eq!(
            ptr_answer(&ptr_reply(77, ip, "", 3), 77, ip),
            PtrAnswer::None
        );
        assert_eq!(ptr_answer(&ptr_query(77, ip), 77, ip), PtrAnswer::Invalid);
        // Compressed target name: label + pointer to "in-addr.arpa" in the question.
        let mut msg = ptr_query(5, ip);
        msg[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        msg[6..8].copy_from_slice(&1u16.to_be_bytes());
        msg.extend([0xc0, 0x0c, 0, 12, 0, 1, 0, 0, 0, 60]);
        let suffix = 12 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 2; // "3.2.1.10." labels
        let data = [vec![2u8, b'g', b'w'], vec![0xc0, suffix as u8]].concat();
        msg.extend((data.len() as u16).to_be_bytes());
        msg.extend(data);
        assert_eq!(
            ptr_answer(&msg, 5, ip),
            PtrAnswer::Name("gw.in-addr.arpa".into())
        );
    }

    #[test]
    fn compression_loops_are_rejected() {
        let mut msg = query(7, 0, "a.local", A, 1);
        assert_eq!(name(&msg, 12).unwrap().0, "a.local");
        msg.extend([0xc0, 0x0c]);
        let at = msg.len() - 2;
        assert_eq!(name(&msg, at).unwrap(), ("a.local".into(), at + 2));
        let looped = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 12];
        assert!(name(&looped, 12).is_none());
    }
}
