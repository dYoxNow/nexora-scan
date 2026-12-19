use super::api::{NetApi, TcpOutcome};
use super::plan::Profile;
use super::rate::Slot;
use crate::model::PortState;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

pub const TIMEOUT: Duration = Duration::from_millis(1500);

/// Rezerwacja połączenia TCP. Pierwszy slot jest zapasem na ACK, które system
/// wysyła tuż po SYN-ACK, więc SYN wychodzi dopiero w drugim slocie
/// ([`wait_connect`]); kolejne sloty to retransmisje SYN po 500 i 1000 ms.
/// Dzięki temu SYN i natychmiastowe ACK nigdy nie przekraczają limitu w oknie
/// 1 s, także zaraz po gęstej serii pingów.
pub fn connect_schedule(period: Duration) -> [Duration; 4] {
    let syn = period.min(Duration::from_millis(250));
    [
        Duration::ZERO,
        syn,
        syn + Duration::from_millis(500),
        syn + Duration::from_millis(1000),
    ]
}

/// Czeka na rezerwację połączenia i na jego slot SYN.
pub fn wait_connect(slot: &Slot<'_>, period: Duration) -> bool {
    slot.wait_at(&connect_schedule(period), 1)
}

pub const CLOSE: [Duration; 1] = [Duration::ZERO];

pub const OT_SAFE: &[u16] = &[
    21, 22, 23, 80, 102, 443, 502, 503, 554, 1502, 1883, 1911, 2222, 2404, 3389, 4840, 4841, 4842,
    4843, 5900, 8000, 8080, 8443, 8554, 20000, 34567, 34962, 34963, 34964, 37777, 44818, 48010,
];

const IT_EXTRA: &[u16] = &[
    25, 53, 88, 110, 111, 135, 139, 143, 389, 445, 465, 515, 587, 631, 636, 873, 993, 995, 1080,
    1433, 1521, 1723, 1935, 2000, 2049, 2082, 2083, 3000, 3128, 3268, 3306, 4443, 4786, 4911, 5000,
    5001, 5060, 5061, 5432, 5672, 5800, 5901, 5902, 5903, 5985, 5986, 6000, 6379, 6443, 7000, 7070,
    8008, 8081, 8088, 8291, 8728, 8729, 8883, 8888, 9000, 9090, 9100, 9200, 9443, 10000, 27017,
    49152, 50000, 5938, 5650, 6783, 8040, 21115,
];

pub fn default_ports(profile: Profile) -> Vec<u16> {
    let mut ports = match profile {
        Profile::OtSafe => OT_SAFE.to_vec(),
        Profile::ItStandard => [OT_SAFE, IT_EXTRA].concat(),
        Profile::PassiveOnly | Profile::Custom(_) => Vec::new(),
    };
    ports.sort_unstable();
    ports.dedup();
    ports
}

pub fn probe(
    api: &dyn NetApi,
    slot: &Slot<'_>,
    source: IpAddr,
    target: SocketAddr,
    cancelled: &dyn Fn() -> bool,
) -> Option<io::Result<PortState>> {
    let period = slot.period()?;
    if !wait_connect(slot, period) {
        return None;
    }
    Some(
        api.tcp_connect(source, target, TIMEOUT, cancelled)
            .map(|outcome| match outcome {
                TcpOutcome::Open(session) => {
                    let _ = slot.wait(&CLOSE);
                    session.close();
                    PortState::Open
                }
                TcpOutcome::Closed => PortState::Closed,
                TcpOutcome::Filtered => PortState::Filtered,
            }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_lists_match_the_profiles() {
        let ot = default_ports(Profile::OtSafe);
        assert!((28..=36).contains(&ot.len()), "{}", ot.len());
        for port in [102, 502, 2404, 4840, 20000, 44818, 554, 80, 443] {
            assert!(ot.contains(&port));
        }
        let it = default_ports(Profile::ItStandard);
        assert!((90..=110).contains(&it.len()), "{}", it.len());
        assert!(ot.iter().all(|p| it.contains(p)));
        assert!(default_ports(Profile::PassiveOnly).is_empty());
    }
}
