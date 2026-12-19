use crate::scan::api::{EchoReply, Hop, Mac, NetApi, TcpOutcome, TcpSession, UdpReply};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::{
    io::{self, Read, Write},
    mem::{MaybeUninit, size_of},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6},
    os::windows::io::AsRawSocket,
    ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_BAD_NET_NAME, ERROR_GEN_FAILURE, INVALID_HANDLE_VALUE,
    },
    NetworkManagement::{
        IpHelper::{
            GetIfEntry2, GetIpInterfaceEntry, ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IP_SUCCESS,
            IP_TTL_EXPIRED_TRANSIT, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2Ex,
            InitializeIpInterfaceEntry, MIB_IF_ROW2, MIB_IPINTERFACE_ROW, MIB_IPNET_ROW2,
            ResolveIpNetEntry2, SendARP,
        },
        Ndis::{IfOperStatusUp, NET_LUID_LH},
    },
    Networking::WinSock::{
        AF_INET, IN_ADDR, IN_ADDR_0, NlnsIncomplete, NlnsUnreachable, POLLERR, POLLHUP, POLLWRNORM,
        SOCKADDR_IN, SOCKADDR_INET, WSAPOLLFD, WSAPoll,
    },
};

const POLL_STEP: Duration = Duration::from_millis(50);
const WSAECONNREFUSED: i32 = 10061;
const WSAEWOULDBLOCK: i32 = 10035;
const WSAECONNRESET: i32 = 10054;
const ECHO_DATA: &[u8; 32] = b"abcdefghijklmnopqrstuvwabcdefghi";

#[derive(Default)]
pub struct WindowsNet;

fn v4(ip: Ipv4Addr) -> u32 {
    u32::from_ne_bytes(ip.octets())
}

fn sockaddr_v4(ip: Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 { S_addr: v4(ip) },
            },
            sin_zero: [0; 8],
        },
    }
}

fn mac(bytes: &[u8]) -> Option<Mac> {
    let mac: Mac = bytes.get(..6)?.try_into().ok()?;
    (mac != [0; 6]).then_some(mac)
}

impl WindowsNet {
    fn send_arp(&self, source: Ipv4Addr, target: Ipv4Addr) -> io::Result<Option<Mac>> {
        let mut buffer = [0u8; 8];
        let mut len = buffer.len() as u32;
        let rc = unsafe { SendARP(v4(target), v4(source), buffer.as_mut_ptr().cast(), &mut len) };
        match rc {
            0 if len == 6 => Ok(mac(&buffer)),
            0 | ERROR_BAD_NET_NAME | ERROR_GEN_FAILURE => Ok(None),
            rc => Err(io::Error::from_raw_os_error(rc as i32)),
        }
    }
}

struct Connection(Socket);

impl Connection {
    fn new(socket: Socket) -> io::Result<Self> {
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(POLL_STEP))?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        socket.set_tcp_nodelay(true)?;
        Ok(Self(socket))
    }
}

fn echo(
    source: Ipv4Addr,
    target: Ipv4Addr,
    ttl: Option<u8>,
    timeout: Duration,
) -> io::Result<Option<ICMP_ECHO_REPLY>> {
    let handle = unsafe { IcmpCreateFile() };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut reply = vec![0u64; (size_of::<ICMP_ECHO_REPLY>() + ECHO_DATA.len() + 64) / 8 + 1];
    let size = (reply.len() * 8) as u32;
    let ms = timeout.as_millis().clamp(1, 5000) as u32;
    let options = IP_OPTION_INFORMATION {
        Ttl: ttl.unwrap_or(128),
        Tos: 0,
        Flags: 0,
        OptionsSize: 0,
        OptionsData: ptr::null_mut(),
    };
    let count = unsafe {
        IcmpSendEcho2Ex(
            handle,
            ptr::null_mut(),
            None,
            ptr::null(),
            v4(source),
            v4(target),
            ECHO_DATA.as_ptr().cast(),
            ECHO_DATA.len() as u16,
            if ttl.is_some() { &options } else { ptr::null() },
            reply.as_mut_ptr().cast(),
            size,
            ms,
        )
    };
    let error = io::Error::last_os_error();
    unsafe { IcmpCloseHandle(handle) };
    if count == 0 {
        return match error.raw_os_error() {
            Some(code) if code == IP_TTL_EXPIRED_TRANSIT as i32 => Ok(Some(unsafe {
                ptr::read_unaligned(reply.as_ptr().cast::<ICMP_ECHO_REPLY>())
            })),
            Some(0 | 11000..=11050) | None => Ok(None),
            Some(_) => Err(error),
        };
    }
    Ok(Some(unsafe {
        ptr::read_unaligned(reply.as_ptr().cast::<ICMP_ECHO_REPLY>())
    }))
}

fn local(source: IpAddr, target: SocketAddr) -> SocketAddr {
    match (source, target) {
        (IpAddr::V6(src), SocketAddr::V6(dst)) if src.is_unicast_link_local() => {
            SocketAddr::V6(SocketAddrV6::new(src, 0, 0, dst.scope_id()))
        }
        (src, _) => SocketAddr::new(src, 0),
    }
}

fn quiet(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn udp_socket(source: SocketAddr) -> io::Result<Socket> {
    let socket = Socket::new(
        Domain::for_address(source),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    socket.bind(&SockAddr::from(source))?;
    socket.set_read_timeout(Some(POLL_STEP))?;
    Ok(socket)
}

fn receive(socket: &Socket) -> io::Result<Option<(SocketAddr, Vec<u8>)>> {
    let mut buf = [MaybeUninit::<u8>::uninit(); 8192];
    match socket.recv_from(&mut buf) {
        Ok((n, from)) => {
            let data = buf[..n]
                .iter()
                .map(|b| unsafe { b.assume_init() })
                .collect();
            Ok(from.as_socket().map(|from| (from, data)))
        }
        Err(e) if quiet(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

impl TcpSession for Connection {
    fn send(&mut self, data: &[u8]) -> io::Result<()> {
        (&self.0).write_all(data)
    }

    fn recv(
        &mut self,
        buf: &mut [u8],
        timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<Option<usize>> {
        let deadline = Instant::now() + timeout;
        while !cancelled() && Instant::now() < deadline {
            match (&self.0).read(buf) {
                Ok(n) => return Ok(Some(n)),
                Err(e) if quiet(&e) => {}
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => return Ok(Some(0)),
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    fn close(self: Box<Self>) {
        let _ = self.0.set_linger(Some(Duration::ZERO));
    }
}

impl NetApi for WindowsNet {
    fn arp_retransmit(&self, luid: u64) -> Duration {
        let mut row = MIB_IPINTERFACE_ROW::default();
        let rc = unsafe {
            InitializeIpInterfaceEntry(&mut row);
            row.Family = AF_INET;
            row.InterfaceLuid = NET_LUID_LH { Value: luid };
            GetIpInterfaceEntry(&mut row)
        };
        if rc == 0 && row.RetransmitTime > 0 {
            Duration::from_millis(u64::from(row.RetransmitTime))
        } else {
            Duration::from_secs(1)
        }
    }

    fn resolve_arp(
        &self,
        luid: u64,
        source: Ipv4Addr,
        target: Ipv4Addr,
    ) -> io::Result<Option<Mac>> {
        let mut row = MIB_IPNET_ROW2 {
            Address: sockaddr_v4(target),
            InterfaceLuid: NET_LUID_LH { Value: luid },
            ..Default::default()
        };
        let src = sockaddr_v4(source);
        let rc = unsafe { ResolveIpNetEntry2(&mut row, &src) };
        match rc {
            0 => {
                if row.State == NlnsUnreachable
                    || row.State == NlnsIncomplete
                    || row.PhysicalAddressLength != 6
                {
                    return Ok(None);
                }
                Ok(mac(&row.PhysicalAddress))
            }
            ERROR_BAD_NET_NAME => Ok(None),
            ERROR_ACCESS_DENIED => self.send_arp(source, target),
            rc => Err(io::Error::from_raw_os_error(rc as i32)),
        }
    }

    fn icmp_echo(
        &self,
        source: Ipv4Addr,
        target: Ipv4Addr,
        timeout: Duration,
    ) -> io::Result<Option<EchoReply>> {
        Ok(echo(source, target, None, timeout)?.and_then(|reply| {
            (reply.Status == IP_SUCCESS && reply.Address == v4(target)).then_some(EchoReply {
                ttl: reply.Options.Ttl,
                rtt_ms: reply.RoundTripTime,
            })
        }))
    }

    fn icmp_hop(
        &self,
        source: Ipv4Addr,
        target: Ipv4Addr,
        ttl: u8,
        timeout: Duration,
    ) -> io::Result<Hop> {
        Ok(match echo(source, target, Some(ttl), timeout)? {
            Some(reply) if reply.Status == IP_SUCCESS && reply.Address == v4(target) => {
                Hop::Reached
            }
            Some(reply) if reply.Status == IP_TTL_EXPIRED_TRANSIT => {
                Hop::Router(Ipv4Addr::from(reply.Address.to_ne_bytes()))
            }
            _ => Hop::Silent,
        })
    }

    fn tcp_connect(
        &self,
        source: IpAddr,
        target: SocketAddr,
        timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<TcpOutcome> {
        let socket = Socket::new(
            Domain::for_address(target),
            Type::STREAM,
            Some(Protocol::TCP),
        )?;
        socket.set_nonblocking(true)?;
        socket.bind(&SockAddr::from(local(source, target)))?;
        match socket.connect(&SockAddr::from(target)) {
            Ok(()) => return Ok(TcpOutcome::Open(Box::new(Connection::new(socket)?))),
            Err(e) if e.raw_os_error() == Some(WSAEWOULDBLOCK) => {}
            Err(e) if e.raw_os_error() == Some(WSAECONNREFUSED) => return Ok(TcpOutcome::Closed),
            Err(e) => return Err(e),
        }
        let deadline = Instant::now() + timeout;
        loop {
            if cancelled() {
                return Ok(TcpOutcome::Filtered);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(TcpOutcome::Filtered);
            }
            let mut fd = WSAPOLLFD {
                fd: socket.as_raw_socket() as usize,
                events: POLLWRNORM,
                revents: 0,
            };
            let step = left.min(POLL_STEP).as_millis().max(1) as i32;
            let ready = unsafe { WSAPoll(&mut fd, 1, step) };
            if ready < 0 {
                return Err(io::Error::last_os_error());
            }
            if ready == 0 {
                continue;
            }
            if fd.revents & (POLLERR | POLLHUP) != 0 {
                let error = socket.take_error()?;
                return Ok(match error.and_then(|e| e.raw_os_error()) {
                    Some(WSAECONNREFUSED) => TcpOutcome::Closed,
                    _ => TcpOutcome::Filtered,
                });
            }
            if fd.revents & POLLWRNORM != 0 {
                return Ok(match socket.take_error()? {
                    None => TcpOutcome::Open(Box::new(Connection::new(socket)?)),
                    Some(e) if e.raw_os_error() == Some(WSAECONNREFUSED) => TcpOutcome::Closed,
                    Some(_) => TcpOutcome::Filtered,
                });
            }
        }
    }

    fn udp_exchange(
        &self,
        source: IpAddr,
        target: SocketAddr,
        payload: &[u8],
        timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<UdpReply> {
        let socket = udp_socket(local(source, target))?;
        socket.send_to(payload, &SockAddr::from(target))?;
        let deadline = Instant::now() + timeout;
        while !cancelled() && Instant::now() < deadline {
            match receive(&socket) {
                Ok(Some((from, data))) if from.ip() == target.ip() => {
                    return Ok(UdpReply::Data(data));
                }
                Ok(_) => {}
                Err(e) if e.raw_os_error() == Some(WSAECONNRESET) => {
                    return Ok(UdpReply::Unreachable);
                }
                Err(e) => return Err(e),
            }
        }
        Ok(UdpReply::Silent)
    }

    fn udp_discover(
        &self,
        source: Ipv4Addr,
        group: SocketAddr,
        payload: &[u8],
        window: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<Vec<(SocketAddr, Vec<u8>)>> {
        let socket = udp_socket(SocketAddr::new(IpAddr::V4(source), 0))?;
        socket.set_multicast_if_v4(&source)?;
        socket.set_multicast_ttl_v4(1)?;
        socket.set_multicast_loop_v4(false)?;
        socket.send_to(payload, &SockAddr::from(group))?;
        let deadline = Instant::now() + window;
        let mut replies = Vec::new();
        while !cancelled() && Instant::now() < deadline && replies.len() < 4096 {
            match receive(&socket) {
                Ok(Some(reply)) => replies.push(reply),
                Ok(None) => {}
                Err(e) if e.raw_os_error() == Some(WSAECONNRESET) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(replies)
    }

    fn udp_discover6(
        &self,
        if_index: u32,
        group: SocketAddr,
        payload: &[u8],
        window: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<Vec<(SocketAddr, Vec<u8>)>> {
        let socket = udp_socket(SocketAddr::new(
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            0,
        ))?;
        socket.set_multicast_if_v6(if_index)?;
        socket.set_multicast_hops_v6(1)?;
        socket.set_multicast_loop_v6(false)?;
        let mut to = group;
        if let SocketAddr::V6(v6) = &mut to {
            v6.set_scope_id(if_index);
        }
        socket.send_to(payload, &SockAddr::from(to))?;
        let deadline = Instant::now() + window;
        let mut replies = Vec::new();
        while !cancelled() && Instant::now() < deadline && replies.len() < 1024 {
            match receive(&socket) {
                Ok(Some(reply)) => replies.push(reply),
                Ok(None) => {}
                Err(e) if e.raw_os_error() == Some(WSAECONNRESET) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(replies)
    }

    fn ipv6_neighbors(&self, luid: u64) -> Vec<std::net::Ipv6Addr> {
        super::neighbors(luid)
            .map(|rows| {
                rows.into_iter()
                    .filter_map(|(ip, _)| match ip {
                        IpAddr::V6(v6) => Some(v6),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn link_up(&self, luid: u64) -> bool {
        let mut row = MIB_IF_ROW2 {
            InterfaceLuid: NET_LUID_LH { Value: luid },
            ..Default::default()
        };
        unsafe { GetIfEntry2(&mut row) == 0 && row.OperStatus == IfOperStatusUp }
    }
}
