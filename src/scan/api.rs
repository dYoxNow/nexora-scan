use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

pub type Mac = [u8; 6];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EchoReply {
    pub ttl: u8,
    pub rtt_ms: u32,
}

pub enum TcpOutcome {
    Open(Box<dyn TcpSession>),
    Closed,
    Filtered,
}

impl std::fmt::Debug for TcpOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Open(_) => "Open",
            Self::Closed => "Closed",
            Self::Filtered => "Filtered",
        })
    }
}

pub trait TcpSession: Send {
    fn send(&mut self, data: &[u8]) -> io::Result<()>;

    fn recv(
        &mut self,
        buf: &mut [u8],
        timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<Option<usize>>;

    fn close(self: Box<Self>);
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UdpReply {
    Data(Vec<u8>),
    Unreachable,
    Silent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Hop {
    Router(Ipv4Addr),
    Reached,
    Silent,
}

pub trait NetApi: Send + Sync {
    fn arp_retransmit(&self, luid: u64) -> Duration;

    fn resolve_arp(&self, luid: u64, source: Ipv4Addr, target: Ipv4Addr)
    -> io::Result<Option<Mac>>;

    fn icmp_echo(
        &self,
        source: Ipv4Addr,
        target: Ipv4Addr,
        timeout: Duration,
    ) -> io::Result<Option<EchoReply>>;

    fn tcp_connect(
        &self,
        source: IpAddr,
        target: SocketAddr,
        timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<TcpOutcome>;

    fn udp_exchange(
        &self,
        source: IpAddr,
        target: SocketAddr,
        payload: &[u8],
        timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<UdpReply>;

    fn udp_discover(
        &self,
        source: Ipv4Addr,
        group: SocketAddr,
        payload: &[u8],
        window: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<Vec<(SocketAddr, Vec<u8>)>>;

    /// Zapytanie multicast IPv6 (mDNS, LLMNR) z karty o indeksie `if_index`. Zwykłe gniazdo
    /// wysyłające, bez nasłuchu przychodzących połączeń.
    fn udp_discover6(
        &self,
        _if_index: u32,
        _group: SocketAddr,
        _payload: &[u8],
        _window: Duration,
        _cancelled: &dyn Fn() -> bool,
    ) -> io::Result<Vec<(SocketAddr, Vec<u8>)>> {
        Ok(Vec::new())
    }

    /// Sąsiedzi IPv6 karty z tablicy systemu (`GetIpNetTable2`). Tylko odczyt.
    fn ipv6_neighbors(&self, _luid: u64) -> Vec<std::net::Ipv6Addr> {
        Vec::new()
    }

    fn icmp_hop(
        &self,
        source: Ipv4Addr,
        target: Ipv4Addr,
        ttl: u8,
        timeout: Duration,
    ) -> io::Result<Hop>;

    fn link_up(&self, luid: u64) -> bool;
}
