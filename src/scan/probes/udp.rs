use super::ber::{self, Reader};
use super::dns::{self, NBSTAT, PTR, SOA};
use super::{Found, Target, field, ot, text, u16_be};
use crate::model::ObservationKey;

#[derive(Clone, Copy)]
pub struct UdpProbe {
    pub id: &'static str,
    pub port: u16,
    pub request: fn(&Target) -> Vec<u8>,
    pub parse: fn(&[u8]) -> Option<Found>,
}

pub const SNMP_SYSTEM: [&[u32]; 4] = [
    &[1, 3, 6, 1, 2, 1, 1, 1, 0],
    &[1, 3, 6, 1, 2, 1, 1, 2, 0],
    &[1, 3, 6, 1, 2, 1, 1, 5, 0],
    &[1, 3, 6, 1, 2, 1, 1, 7, 0],
];

#[allow(clippy::too_many_arguments)]
fn snmp_pdu(
    version: i64,
    community: &[u8],
    tag: u8,
    id: i64,
    a: i64,
    b: i64,
    oids: &[&[u32]],
) -> Vec<u8> {
    let binds: Vec<Vec<u8>> = oids
        .iter()
        .map(|o| ber::seq(&[ber::oid(o), ber::null()]))
        .collect();
    ber::seq(&[
        ber::int(version),
        ber::octets(community),
        ber::tlv(
            tag,
            &[ber::int(id), ber::int(a), ber::int(b), ber::seq(&binds)].concat(),
        ),
    ])
}

pub fn snmp_get(community: &[u8], id: i64, oids: &[&[u32]]) -> Vec<u8> {
    snmp_pdu(1, community, 0xa0, id, 0, 0, oids)
}

pub fn snmp_bulk(community: &[u8], id: i64, oid: &[u32]) -> Vec<u8> {
    snmp_pdu(1, community, 0xa5, id, 0, 10, &[oid])
}

/// SNMPv1: GetRequest z wersją 0.
pub fn snmp_get_v1(community: &[u8], id: i64, oids: &[&[u32]]) -> Vec<u8> {
    snmp_pdu(0, community, 0xa0, id, 0, 0, oids)
}

/// SNMPv1 nie ma GetBulk: GetNextRequest po jednym wierszu.
pub fn snmp_next_v1(community: &[u8], id: i64, oid: &[u32]) -> Vec<u8> {
    snmp_pdu(0, community, 0xa1, id, 0, 0, &[oid])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bind {
    pub oid: Vec<u32>,
    pub tag: u8,
    pub value: Vec<u8>,
}

pub fn snmp_response(r: &[u8], id: i64) -> Option<Vec<Bind>> {
    let mut msg = Reader::new(Reader::new(r).expect(0x30)?);
    msg.expect(0x02)?;
    msg.expect(0x04)?;
    pdu_binds(msg.expect(0xa2)?, id)
}

/// Zmienne z treści GetResponse (bez znacznika 0xa2); błąd agenta lub inne id → None.
pub fn pdu_binds(body: &[u8], id: i64) -> Option<Vec<Bind>> {
    let mut pdu = Reader::new(body);
    if ber::uint(pdu.expect(0x02)?)? != id as u64 || ber::uint(pdu.expect(0x02)?)? != 0 {
        return None;
    }
    pdu.expect(0x02)?;
    let mut list = Reader::new(pdu.expect(0x30)?);
    let mut binds = Vec::new();
    while let Some(bind) = list.expect(0x30) {
        let mut b = Reader::new(bind);
        let oid = ber::parse_oid(b.expect(0x06)?)?;
        let (tag, value) = b.read()?;
        binds.push(Bind {
            oid,
            tag,
            value: value.to_vec(),
        });
    }
    Some(binds)
}

fn enterprise(oid: &[u32]) -> Option<&'static str> {
    if oid.get(..6)? != [1, 3, 6, 1, 4, 1] {
        return None;
    }
    Some(match oid.get(6)? {
        9 => "Cisco",
        11 => "Hewlett Packard",
        171 => "D-Link",
        248 => "Hirschmann",
        311 => "Microsoft",
        368 => "Axis Communications",
        674 => "Dell",
        1916 => "Extreme Networks",
        2011 => "Huawei",
        2636 => "Juniper Networks",
        4329 => "Siemens",
        4526 => "Netgear",
        8072 => "Net-SNMP",
        8691 => "Moxa",
        12356 => "Fortinet",
        13576 => "WAGO",
        14988 => "MikroTik",
        25506 => "H3C",
        30065 => "Arista",
        39165 => "Hikvision",
        41112 => "Ubiquiti",
        _ => return None,
    })
}

pub fn snmp_system(binds: &[Bind]) -> Option<(Found, bool)> {
    let mut found = Found::new("snmp", "SNMP v2c");
    let mut bridge = false;
    let mut descr = String::new();
    for b in binds {
        match b.oid.get(..8) {
            Some([1, 3, 6, 1, 2, 1, 1, 1]) if b.tag == 4 => descr = text(&b.value),
            Some([1, 3, 6, 1, 2, 1, 1, 2]) if b.tag == 6 => {
                if let Some(v) = ber::parse_oid(&b.value).as_deref().and_then(enterprise) {
                    found = found.with(ObservationKey::Vendor, v);
                }
            }
            Some([1, 3, 6, 1, 2, 1, 1, 5]) if b.tag == 4 => {
                found = found.with(ObservationKey::Name, text(&b.value))
            }
            Some([1, 3, 6, 1, 2, 1, 1, 7]) if b.tag == 2 => {
                bridge = ber::uint(&b.value).is_some_and(|v| v & 2 != 0)
            }
            _ => {}
        }
    }
    if binds.is_empty() {
        return None;
    }
    if !descr.is_empty() {
        found.detail = format!("SNMP v2c · {descr}");
        found = found.with(ObservationKey::Os, descr);
    }
    Some((found, bridge))
}

fn snmp_request(_t: &Target) -> Vec<u8> {
    snmp_get(b"public", 0x4e58, &SNMP_SYSTEM)
}

fn snmp_parse(r: &[u8]) -> Option<Found> {
    snmp_system(&snmp_response(r, 0x4e58)?).map(|f| f.0)
}

fn dns_request(_t: &Target) -> Vec<u8> {
    dns::query(0x4e58, 0, "", SOA, 1)
}

fn dns_parse(r: &[u8]) -> Option<Found> {
    let msg = dns::parse(r)?;
    if msg.id != 0x4e58 || msg.flags & 0x8000 == 0 {
        return None;
    }
    let detail = match msg.flags & 0x0f {
        0 => "DNS, odpowiada na zapytania",
        5 => "DNS, odmawia zapytań",
        _ => "DNS",
    };
    Some(Found::new("dns", detail))
}

fn ntp_request(_t: &Target) -> Vec<u8> {
    let mut r = vec![0u8; 48];
    r[0] = 0x23;
    r
}

fn ntp_parse(r: &[u8]) -> Option<Found> {
    if r.len() < 48 || r[0] & 7 != 4 {
        return None;
    }
    let stratum = r[1];
    let source = if stratum <= 1 {
        field(&r[12..16])
    } else {
        format!("{}.{}.{}.{}", r[12], r[13], r[14], r[15])
    };
    Some(Found::new(
        "ntp",
        format!("NTP, stratum {stratum}, źródło {source}"),
    ))
}

fn netbios_request(_t: &Target) -> Vec<u8> {
    let mut r = vec![0x4e, 0x58, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20];
    r.extend(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    r.extend([0, 0, NBSTAT as u8, 0, 1]);
    r
}

fn netbios_parse(r: &[u8]) -> Option<Found> {
    let msg = dns::parse(r)?;
    let rec = msg.records.iter().find(|x| x.kind == NBSTAT)?;
    let count = usize::from(*rec.data.first()?);
    let mut name = None;
    let mut group = None;
    for entry in rec.data.get(1..1 + count * 18)?.as_chunks::<18>().0 {
        let label = field(&entry[..15]).trim().to_string();
        let flags = u16_be(entry, 16)?;
        if entry[15] == 0 && flags & 0x8000 == 0 {
            name.get_or_insert(label);
        } else if entry[15] == 0 {
            group.get_or_insert(label);
        }
    }
    let name = name?;
    let mut detail = format!("NetBIOS · {name}");
    if let Some(g) = group {
        detail = format!("{detail} · grupa {g}");
    }
    Some(Found::new("netbios", detail).with(ObservationKey::Name, name))
}

fn bacnet_request(_t: &Target) -> Vec<u8> {
    vec![0x81, 0x0a, 0x00, 0x08, 0x01, 0x00, 0x10, 0x08]
}

fn bacnet_parse(r: &[u8]) -> Option<Found> {
    if r.first() != Some(&0x81) || r.get(4) != Some(&0x01) {
        return None;
    }
    let control = *r.get(5)?;
    let mut at = 6;
    if control & 0x20 != 0 {
        at += 3 + usize::from(*r.get(at + 2)?);
    }
    if control & 0x08 != 0 {
        at += 3 + usize::from(*r.get(at + 2)?);
    }
    if control & 0x20 != 0 {
        at += 1;
    }
    let apdu = r.get(at..)?;
    if apdu.get(..3)? != [0x10, 0x00, 0xc4] {
        return None;
    }
    let object = super::u32_be(apdu, 3)?;
    let instance = object & 0x3f_ffff;
    let mut rest = &apdu[7..];
    let mut values = Vec::new();
    for _ in 0..3 {
        let len = usize::from(*rest.first()? & 7);
        values.push(ber::uint(rest.get(1..1 + len)?));
        rest = &rest[1 + len..];
    }
    let vendor = values[2];
    let mut detail = format!("BACnet/IP · urządzenie {instance}");
    if let Some(v) = vendor {
        detail = format!("{detail} · producent ID {v}");
    }
    Some(Found::new("bacnet", detail))
}

fn last(ip: std::net::IpAddr) -> u8 {
    match ip {
        std::net::IpAddr::V4(v) => v.octets()[3],
        std::net::IpAddr::V6(v) => v.octets()[15],
    }
}

fn fins_request(t: &Target) -> Vec<u8> {
    vec![
        0x80,
        0,
        0x02,
        0,
        last(t.ip),
        0,
        0,
        last(t.source),
        0,
        0x4e,
        0x05,
        0x01,
    ]
}

fn fins_parse(r: &[u8]) -> Option<Found> {
    if r.len() < 14 || r[0] & 0x40 == 0 || r[10..12] != [0x05, 0x01] {
        return None;
    }
    if r[12..14] != [0, 0] {
        return Some(Found::new("fins", "Omron FINS"));
    }
    let model = field(r.get(14..34)?);
    let version = field(r.get(34..54).unwrap_or_default());
    Some(
        Found::new(
            "fins",
            format!("Omron FINS · {model} {version}").trim().to_string(),
        )
        .with(ObservationKey::Vendor, "OMRON")
        .with(ObservationKey::Model, model)
        .with(ObservationKey::Firmware, version),
    )
}

fn knx_request(_t: &Target) -> Vec<u8> {
    vec![
        0x06, 0x10, 0x02, 0x03, 0x00, 0x0e, 0x08, 0x01, 0, 0, 0, 0, 0, 0,
    ]
}

fn knx_parse(r: &[u8]) -> Option<Found> {
    if r.get(..4)? != [0x06, 0x10, 0x02, 0x04] {
        return None;
    }
    let dib = r.get(6..)?;
    if dib.get(1) != Some(&1) || dib.len() < 54 {
        return Some(Found::new("knx", "KNXnet/IP"));
    }
    let address = u16_be(dib, 4)?;
    let name = field(&dib[24..54]);
    let detail = format!(
        "KNXnet/IP · {name} · adres {}.{}.{}",
        address >> 12,
        (address >> 8) & 0xf,
        address & 0xff
    );
    Some(Found::new("knx", detail).with(ObservationKey::Name, name))
}

fn coap_request(_t: &Target) -> Vec<u8> {
    let mut r = vec![0x40, 0x01, 0x4e, 0x58, 0xbb];
    r.extend(b".well-known");
    r.push(0x04);
    r.extend(b"core");
    r
}

fn coap_parse(r: &[u8]) -> Option<Found> {
    if r.len() < 4 || r[0] >> 6 != 1 || r[1] >> 5 == 0 {
        return None;
    }
    let code = format!("{}.{:02}", r[1] >> 5, r[1] & 0x1f);
    let payload = r
        .iter()
        .position(|b| *b == 0xff)
        .map(|i| text(&r[i + 1..]))
        .unwrap_or_default();
    let mut detail = format!("CoAP {code}");
    if !payload.is_empty() {
        detail = format!(
            "{detail} · {}",
            payload.chars().take(100).collect::<String>()
        );
    }
    Some(Found::new("coap", detail))
}

fn dnp3_request(_t: &Target) -> Vec<u8> {
    ot::dnp3_request()
}

pub const UNICAST: &[UdpProbe] = &[
    UdpProbe {
        id: "snmp",
        port: 161,
        request: snmp_request,
        parse: snmp_parse,
    },
    UdpProbe {
        id: "netbios",
        port: 137,
        request: netbios_request,
        parse: netbios_parse,
    },
    UdpProbe {
        id: "dns",
        port: 53,
        request: dns_request,
        parse: dns_parse,
    },
    UdpProbe {
        id: "ntp",
        port: 123,
        request: ntp_request,
        parse: ntp_parse,
    },
    UdpProbe {
        id: "dnp3",
        port: 20000,
        request: dnp3_request,
        parse: ot::dnp3_reply,
    },
    UdpProbe {
        id: "bacnet",
        port: 47808,
        request: bacnet_request,
        parse: bacnet_parse,
    },
    UdpProbe {
        id: "fins",
        port: 9600,
        request: fins_request,
        parse: fins_parse,
    },
    UdpProbe {
        id: "knx",
        port: 3671,
        request: knx_request,
        parse: knx_parse,
    },
    UdpProbe {
        id: "coap",
        port: 5683,
        request: coap_request,
        parse: coap_parse,
    },
];

pub const WSD_GROUP: ([u8; 4], u16) = ([239, 255, 255, 250], 3702);
pub const SSDP_GROUP: ([u8; 4], u16) = ([239, 255, 255, 250], 1900);
pub const MDNS_GROUP: ([u8; 4], u16) = ([224, 0, 0, 251], 5353);

pub fn wsd_probe() -> Vec<u8> {
    concat!(
        r#"<?xml version="1.0" encoding="UTF-8"?>"#,
        r#"<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:dn="http://www.onvif.org/ver10/network/wsdl">"#,
        r#"<e:Header><w:MessageID>uuid:6e6578f2-7261-4d00-9c00-000000002013</w:MessageID>"#,
        r#"<w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>"#,
        r#"<w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>"#,
        r#"<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>"#
    )
    .as_bytes()
    .to_vec()
}

fn element<'a>(xml: &'a str, local: &str) -> Option<&'a str> {
    let open = xml
        .find(&format!(":{local}>"))
        .or_else(|| xml.find(&format!("<{local}>")))?;
    let start = open + xml[open..].find('>')? + 1;
    let end = start + xml[start..].find("</")?;
    Some(&xml[start..end])
}

fn unescape(s: &str) -> String {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(v) = s
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    text(&out)
}

pub fn wsd_parse(r: &[u8]) -> Option<Found> {
    let xml = String::from_utf8_lossy(r);
    if !xml.contains("ProbeMatch") {
        return None;
    }
    let mut found = Found::new("onvif", "ONVIF");
    let mut parts = Vec::new();
    for scope in element(&xml, "Scopes")
        .unwrap_or_default()
        .split_whitespace()
    {
        let Some(rest) = scope.strip_prefix("onvif://www.onvif.org/") else {
            continue;
        };
        let (kind, value) = rest.split_once('/').unwrap_or((rest, ""));
        let value = unescape(value);
        match kind {
            "name" => found = found.with(ObservationKey::Name, &value),
            "hardware" => {
                parts.push(value.clone());
                found = found.with(ObservationKey::Model, &value);
            }
            "mfr" | "manufacturer" => found = found.with(ObservationKey::Vendor, &value),
            _ => {}
        }
    }
    if !parts.is_empty() {
        found.detail = format!("ONVIF · {}", parts.join(" · "));
    }
    Some(found)
}

pub fn ssdp_search() -> Vec<u8> {
    b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\nUSER-AGENT: NexoraScan\r\n\r\n".to_vec()
}

pub fn ssdp_parse(r: &[u8]) -> Option<Found> {
    if !r.starts_with(b"HTTP/1.1 200") {
        return None;
    }
    let head = String::from_utf8_lossy(r);
    let server = super::header(&head, "server").map(super::clean)?;
    Some(Found::new("ssdp", format!("SSDP · {server}")))
}

pub fn mdns_query() -> Vec<u8> {
    dns::query(0x4e58, 0, "_services._dns-sd._udp.local", PTR, 1)
}

pub fn mdns_parse(r: &[u8]) -> Option<Found> {
    let msg = dns::parse(r)?;
    if msg.flags & 0x8000 == 0 {
        return None;
    }
    let mut services = Vec::new();
    let mut host = None;
    for rec in &msg.records {
        match rec.kind {
            PTR if rec.name.starts_with("_services") => {
                if let Some((name, _)) = dns::name(r, rec.data_at) {
                    let kind = name.trim_end_matches(".local").to_string();
                    if !services.contains(&kind) {
                        services.push(kind);
                    }
                }
            }
            dns::A if rec.name.ends_with(".local") => {
                host.get_or_insert(rec.name.trim_end_matches(".local").to_string());
            }
            dns::SRV => {
                if let Some((target, _)) = dns::name(r, rec.data_at + 6) {
                    host.get_or_insert(target.trim_end_matches(".local").to_string());
                }
            }
            _ => {}
        }
    }
    if services.is_empty() && host.is_none() {
        return None;
    }
    let mut found = Found::new("mdns", format!("mDNS · {}", services.join(", ")));
    if !services.is_empty() {
        found = found.with(ObservationKey::Protocol, services.join(", "));
    }
    if let Some(h) = host {
        found = found.with(ObservationKey::Name, h);
    }
    Some(found)
}
