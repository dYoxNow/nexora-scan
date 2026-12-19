use crate::model::ObservationKey;
use std::{net::IpAddr, time::Duration};

pub mod ber;
pub mod dns;
pub mod it;
pub mod ot;
pub mod snmpv3;
pub mod tls;
pub mod udp;
pub mod web;

pub const LIMIT: usize = 64 * 1024;
pub const PAGE: usize = 8 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct Target {
    pub ip: IpAddr,
    pub port: u16,
    pub source: IpAddr,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    pub probe: &'static str,
    pub detail: String,
    pub fields: Vec<(ObservationKey, String)>,
}

impl Found {
    pub fn new(probe: &'static str, detail: impl Into<String>) -> Self {
        Self {
            probe,
            detail: detail.into(),
            fields: Vec::new(),
        }
    }

    pub fn with(mut self, key: ObservationKey, value: impl AsRef<str>) -> Self {
        let value = clean(value.as_ref());
        if !value.is_empty() {
            self.fields.push((key, value));
        }
        self
    }
}

pub trait Exchange {
    fn ask(&mut self, request: &[u8], wait: Duration, done: &dyn Fn(&[u8]) -> bool) -> Vec<u8>;
}

pub type TcpProbe = fn(&mut dyn Exchange, &Target) -> Option<Found>;

pub fn tcp(id: &str) -> Option<TcpProbe> {
    Some(match id {
        "tls" => tls::probe,
        "rtsp" => web::rtsp,
        "sip" => web::sip,
        "rdp" => it::rdp,
        "smb" => it::smb,
        "mssql" => it::mssql,
        "postgres" => it::postgres,
        "redis" => it::redis,
        "mqtt" => it::mqtt,
        "amqp" => it::amqp,
        "rtmp" => it::rtmp,
        "ldap" => it::ldap,
        "modbus" => ot::modbus,
        "sunspec" => ot::sunspec,
        "s7" => ot::s7,
        "mms" => ot::mms,
        "opcua" => ot::opcua,
        "iec104" => ot::iec104,
        "dnp3" => ot::dnp3,
        "enip" => ot::enip,
        "fox" => ot::fox,
        _ => return None,
    })
}

pub const ANSWER: Duration = Duration::from_millis(1500);

pub fn clean(raw: &str) -> String {
    let mut out = String::new();
    for word in raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
    {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
        if out.chars().count() >= 160 {
            return out.chars().take(160).collect();
        }
    }
    out
}

pub fn text(bytes: &[u8]) -> String {
    clean(&String::from_utf8_lossy(&strip_terminal(bytes)))
}

/// Usuwa negocjację Telnet (IAC …) i sekwencje sterujące ANSI (ESC [ …),
/// które w banerach konsol przełączników wyglądają jak „�� [0m [2J”.
pub fn strip_terminal(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            0xff => {
                // IAC SB … IAC SE albo IAC polecenie [opcja].
                match bytes.get(i + 1) {
                    Some(0xfa) => {
                        i += 2;
                        while i < bytes.len()
                            && !(bytes[i] == 0xff && bytes.get(i + 1) == Some(&0xf0))
                        {
                            i += 1;
                        }
                        i += 2;
                    }
                    Some(0xfb..=0xfe) => i += 3,
                    Some(_) => i += 2,
                    None => i += 1,
                }
            }
            0x1b => {
                i += 1;
                if bytes.get(i) == Some(&b'[') {
                    i += 1;
                    while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                        i += 1;
                    }
                }
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

pub fn field(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    text(&bytes[..end])
}

pub fn sample(bytes: &[u8]) -> String {
    let head = &bytes[..bytes.len().min(64)];
    let hex = head
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    let ascii: String = head
        .iter()
        .map(|b| {
            if b.is_ascii_graphic() || *b == b' ' {
                *b as char
            } else {
                '.'
            }
        })
        .collect();
    format!("{hex} | {ascii}")
}

pub fn u16_be(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

pub fn u16_le(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

pub fn u32_le(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

pub fn u32_be(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

pub fn tpkt_done(b: &[u8]) -> bool {
    b.len() >= 4 && b[0] == 3 && u16_be(b, 2).is_some_and(|n| b.len() >= usize::from(n))
}

pub fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

#[cfg(test)]
pub mod recorded;

#[cfg(test)]
mod banner_tests {
    use super::*;

    #[test]
    fn telnet_negotiation_and_ansi_codes_are_dropped() {
        let raw = b"\xff\xfb\x01\xff\xfb\x03\xff\xfd\x18\x1b[0m\x1b[2J\r\nMOXA EtherDevice Switch EDS-408A\r\n";
        assert_eq!(text(raw), "MOXA EtherDevice Switch EDS-408A");
        let sub = b"\xff\xfa\x18\x01\xff\xf0login:";
        assert_eq!(text(sub), "login:");
    }

    #[test]
    fn http_realm_keeps_only_the_name() {
        let page = b"HTTP/1.1 401 Unauthorized\r\nServer: lighttpd/1.4.37\r\nWWW-Authenticate: Digest realm=\"Autentykacja\", nonce=\"151f9a8a\", qop=\"auth\"\r\n\r\n";
        let (detail, _) = web::summary(page).unwrap();
        assert_eq!(
            detail,
            "HTTP 401 · lighttpd/1.4.37 · logowanie \"Autentykacja\""
        );
    }
}
