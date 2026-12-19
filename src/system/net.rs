use crate::domain::{Adapter, mac, now};
use anyhow::{Result, bail, ensure};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr, slice,
};
use windows_sys::{
    Win32::{
        NetworkManagement::IpHelper::{
            ConvertInterfaceLuidToGuid, FreeMibTable, GAA_FLAG_INCLUDE_ALL_INTERFACES,
            GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, GAA_FLAG_SKIP_ANYCAST,
            GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, GetBestRoute2, GetIpForwardTable2,
            GetIpInterfaceTable, GetIpNetTable2, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_ROW2,
            MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_IPINTERFACE_TABLE, MIB_IPNET_TABLE2,
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, AF_UNSPEC, NlnsIncomplete, NlnsUnreachable, SOCKADDR_IN,
            SOCKADDR_IN6, SOCKADDR_INET, SOCKET_ADDRESS,
        },
    },
    core::GUID,
};

fn guid(g: &GUID) -> String {
    uuid::Uuid::from_fields(g.data1, g.data2, g.data3, &g.data4).to_string()
}

fn text(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    unsafe {
        while n < 512 && *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(slice::from_raw_parts(p, n))
    }
}

fn socket_ip(a: &SOCKET_ADDRESS) -> Option<IpAddr> {
    if a.lpSockaddr.is_null() {
        return None;
    }
    let size = a.iSockaddrLength as usize;
    unsafe {
        match (*a.lpSockaddr).sa_family {
            AF_INET if size >= size_of::<SOCKADDR_IN>() => {
                let s = &*a.lpSockaddr.cast::<SOCKADDR_IN>();
                Some(IpAddr::V4(Ipv4Addr::from(
                    s.sin_addr.S_un.S_addr.to_ne_bytes(),
                )))
            }
            AF_INET6 if size >= size_of::<SOCKADDR_IN6>() => {
                let s = &*a.lpSockaddr.cast::<SOCKADDR_IN6>();
                Some(IpAddr::V6(Ipv6Addr::from(s.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }
}

fn inet_ip(a: &SOCKADDR_INET) -> Option<IpAddr> {
    unsafe {
        match a.si_family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                a.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            ))),
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(a.Ipv6.sin6_addr.u.Byte))),
            _ => None,
        }
    }
}

fn kind(if_type: u32, label: &str) -> &'static str {
    let label = label.to_lowercase();
    match if_type {
        24 => "Loopback",
        131 => "Tunel",
        23 => "VPN",
        _ if label.contains("hyper-v")
            || label.contains("vethernet")
            || label.contains("virtualbox")
            || label.contains("vmware") =>
        {
            "Wirtualna"
        }
        _ if label.contains("vpn")
            || label.contains("wireguard")
            || label.contains("tap-")
            || label.contains("openvpn")
            || label.contains("fortinet")
            || label.contains("anyconnect")
            || label.contains("wintun")
            || label.contains("pangp")
            || label.contains("globalprotect")
            || label.contains("pulse secure")
            || label.contains("ivanti")
            || label.contains("sonicwall")
            || label.contains("check point")
            || label.contains("zscaler")
            || label.contains("nordlynx")
            || label.contains("tailscale")
            || label.contains("data channel offload") =>
        {
            "VPN"
        }
        6 | 62 | 117 => "Ethernet",
        71 => "Wi-Fi",
        243 | 244 => "Komórkowa",
        _ => "Inna",
    }
}

pub fn cards() -> Result<Vec<Adapter>> {
    let flags = GAA_FLAG_INCLUDE_ALL_INTERFACES
        | GAA_FLAG_INCLUDE_PREFIX
        | GAA_FLAG_INCLUDE_GATEWAYS
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST;
    let mut size = 32 * 1024u32;
    for _ in 0..5 {
        ensure!(size <= 32 * 1024 * 1024, "Za duża lista kart sieciowych.");
        let mut arena = vec![0u64; (size as usize).div_ceil(8)];
        let head = arena.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let rc = unsafe {
            GetAdaptersAddresses(u32::from(AF_UNSPEC), flags, ptr::null(), head, &mut size)
        };
        if rc == 111 {
            continue;
        }
        if rc == 232 {
            return Ok(Vec::new());
        }
        ensure!(rc == 0, "Nie odczytano kart sieciowych (kod Windows {rc}).");
        let mut out = Vec::new();
        let mut cursor = head.cast_const();
        while let Some(row) = unsafe { cursor.as_ref() } {
            cursor = row.Next;
            let mut g = GUID::default();
            if unsafe { ConvertInterfaceLuidToGuid(&row.Luid, &mut g) } != 0 {
                continue;
            }
            let name = text(row.FriendlyName);
            let description = text(row.Description);
            let kind = kind(row.IfType, &format!("{name} {description}"));
            let len = (row.PhysicalAddressLength as usize).min(8);
            let mut card = Adapter {
                guid: guid(&g),
                luid: unsafe { row.Luid.Value },
                index: unsafe { row.Anonymous1.Anonymous.IfIndex },
                v6_index: row.Ipv6IfIndex,
                physical: matches!(kind, "Ethernet" | "Wi-Fi" | "Komórkowa"),
                kind: kind.into(),
                name,
                description,
                if_type: row.IfType,
                status: row.OperStatus as u32,
                mtu: row.Mtu,
                speed: if row.ReceiveLinkSpeed == u64::MAX {
                    0
                } else {
                    row.ReceiveLinkSpeed
                },
                mac: mac(&row.PhysicalAddress[..len]),
                mac_len: row.PhysicalAddressLength,
                addresses_ok: true,
                at: now(),
                ..Default::default()
            };
            let mut p = row.FirstUnicastAddress.cast_const();
            while let Some(a) = unsafe { p.as_ref() } {
                if let Some(ip) = socket_ip(&a.Address) {
                    card.ips.push(format!("{ip}/{}", a.OnLinkPrefixLength));
                }
                p = a.Next;
            }
            let mut p = row.FirstGatewayAddress.cast_const();
            while let Some(a) = unsafe { p.as_ref() } {
                if let Some(ip) = socket_ip(&a.Address) {
                    card.gateways.push(ip.to_string());
                }
                p = a.Next;
            }
            let mut p = row.FirstDnsServerAddress.cast_const();
            while let Some(a) = unsafe { p.as_ref() } {
                if let Some(ip) = socket_ip(&a.Address) {
                    card.dns.push(ip.to_string());
                }
                p = a.Next;
            }
            if let Some(server) = socket_ip(&row.Dhcpv4Server) {
                card.dhcp = server.to_string();
            }
            card.ips.dedup();
            card.gateways.dedup();
            out.push(card);
        }
        if let Ok(silent) = without_arp() {
            for card in &mut out {
                card.no_arp = silent.contains(&card.luid);
            }
        }
        if let Ok(routes) = routes() {
            for card in &mut out {
                card.routes = routes
                    .iter()
                    .filter(|(luid, _)| *luid == card.luid)
                    .map(|(_, r)| r.clone())
                    .collect();
            }
        }
        out.sort_by_key(|a| {
            (
                !(a.active() && a.kind == "Ethernet"),
                !a.active(),
                !a.physical,
                a.index,
            )
        });
        return Ok(out);
    }
    bail!("Windows zmieniał listę kart. Odśwież listę.")
}

fn without_arp() -> Result<Vec<u64>> {
    let mut table: *mut MIB_IPINTERFACE_TABLE = ptr::null_mut();
    unsafe {
        let rc = GetIpInterfaceTable(AF_INET, &mut table);
        ensure!(
            rc == 0 && !table.is_null(),
            "Nie odczytano interfejsów IPv4 ({rc})."
        );
        let n = ((*table).NumEntries as usize).min(1_000_000);
        let rows = slice::from_raw_parts(
            ptr::addr_of!((*table).Table).cast::<MIB_IPINTERFACE_ROW>(),
            n,
        );
        let out = rows
            .iter()
            .filter(|row| !row.SupportsNeighborDiscovery)
            .map(|row| row.InterfaceLuid.Value)
            .collect();
        FreeMibTable(table.cast());
        Ok(out)
    }
}

fn routes() -> Result<Vec<(u64, String)>> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = ptr::null_mut();
    unsafe {
        let rc = GetIpForwardTable2(AF_INET, &mut table);
        ensure!(
            rc == 0 && !table.is_null(),
            "Nie odczytano tablicy tras ({rc})."
        );
        let n = ((*table).NumEntries as usize).min(1_000_000);
        let rows = slice::from_raw_parts(
            ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            n,
        );
        let mut out = Vec::new();
        for row in rows {
            if let Some(IpAddr::V4(ip)) = inet_ip(&row.DestinationPrefix.Prefix) {
                out.push((
                    row.InterfaceLuid.Value,
                    format!("{ip}/{}", row.DestinationPrefix.PrefixLength),
                ));
            }
        }
        FreeMibTable(table.cast());
        Ok(out)
    }
}

pub fn neighbors(luid: u64) -> Result<Vec<(IpAddr, Option<[u8; 6]>)>> {
    let mut table: *mut MIB_IPNET_TABLE2 = ptr::null_mut();
    unsafe {
        let rc = GetIpNetTable2(AF_UNSPEC, &mut table);
        ensure!(
            rc == 0 && !table.is_null(),
            "Nie odczytano tablicy ARP ({rc})."
        );
        let n = ((*table).NumEntries as usize).min(1_000_000);
        let rows = slice::from_raw_parts(
            ptr::addr_of!((*table).Table)
                .cast::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPNET_ROW2>(),
            n,
        );
        let mut out = Vec::new();
        for row in rows {
            if row.InterfaceLuid.Value != luid
                || row.State == NlnsUnreachable
                || row.State == NlnsIncomplete
            {
                continue;
            }
            let Some(ip) = inet_ip(&row.Address) else {
                continue;
            };
            if ip.is_multicast() || ip.is_unspecified() || ip.is_loopback() {
                continue;
            }
            let mac: Option<[u8; 6]> = (row.PhysicalAddressLength == 6)
                .then(|| row.PhysicalAddress[..6].try_into().ok())
                .flatten()
                .filter(|m: &[u8; 6]| *m != [0; 6] && m[0] & 1 == 0);
            if mac.is_some() {
                out.push((ip, mac));
            }
        }
        FreeMibTable(table.cast());
        Ok(out)
    }
}

/// Najlepsza trasa systemu do adresu IPv4 (`GetBestRoute2`). Tylko odczyt tablicy tras;
/// program nigdy nie dodaje adresów ani tras.
pub fn best_route(target: Ipv4Addr) -> Option<crate::scan::route::BestRoute> {
    use windows_sys::Win32::Networking::WinSock::{IN_ADDR, IN_ADDR_0};
    let dest = SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(target.octets()),
                },
            },
            sin_zero: [0; 8],
        },
    };
    // SAFETY: zerowe struktury wyjściowe o właściwym rozmiarze; wskaźniki żyją przez wywołanie.
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        let mut source: SOCKADDR_INET = std::mem::zeroed();
        let rc = GetBestRoute2(ptr::null(), 0, ptr::null(), &dest, 0, &mut row, &mut source);
        if rc != 0 {
            return None;
        }
        let next_hop = match inet_ip(&row.NextHop) {
            Some(IpAddr::V4(ip)) if !ip.is_unspecified() => Some(ip),
            _ => None,
        };
        Some(crate::scan::route::BestRoute {
            luid: row.InterfaceLuid.Value,
            next_hop,
        })
    }
}
