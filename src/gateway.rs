// answers plain dns for <host>.<domain> with the address <host>.local has on an interface's network, so a client that
// cannot ask mdns there, such as a wireguard peer, finds that network's hosts by name

use crate::{addr, dns};
use socket2::{Domain, Protocol, Socket, Type};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const PORT: u16 = 5353;
const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
// RFC 6762 §6.7: about as long as a one-shot resolver waits
const WAIT: Duration = Duration::from_secs(1);
// a network's addresses come from dhcp, so a client asks again soon
const TTL: u32 = 10;
const TCP_IDLE: Duration = Duration::from_secs(10);
// queries answered at once, each a thread asking mdns for up to WAIT; one past these is dropped, and its client asks
// again
const LOOKUPS: usize = 64;
const CONNECTIONS: usize = 16;

// a place among at most `max` taken at once, given back when dropped
struct Slot(&'static AtomicUsize);

impl Slot {
    fn take(count: &'static AtomicUsize, max: usize) -> Option<Slot> {
        count
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()
            .map(|_| Slot(count))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

static LOOKING: AtomicUsize = AtomicUsize::new(0);
static CONNECTED: AtomicUsize = AtomicUsize::new(0);

pub fn run(listen: &str, domain: &str, iface: &str) -> io::Result<()> {
    let udp = Arc::new(UdpSocket::bind(listen)?);
    let tcp = TcpListener::bind(listen)?;
    let at: Arc<(String, String)> = Arc::new((domain.to_string(), iface.to_string()));
    let tcp_at = Arc::clone(&at);
    thread::spawn(move || {
        for stream in tcp.incoming().flatten() {
            let Some(slot) = Slot::take(&CONNECTED, CONNECTIONS) else {
                continue;
            };
            let at = Arc::clone(&tcp_at);
            thread::spawn(move || {
                let _ = serve_tcp(stream, &at.0, &at.1);
                drop(slot);
            });
        }
    });
    let mut buf = [0u8; 4096];
    loop {
        let (len, from) = match udp.recv_from(&mut buf) {
            Ok(got) => got,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            // windows reports an earlier send's icmp port unreachable on the next receive
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
            Err(e) => return Err(e),
        };
        let Some(slot) = Slot::take(&LOOKING, LOOKUPS) else {
            continue;
        };
        let packet = buf[..len].to_vec();
        let (udp, at) = (Arc::clone(&udp), Arc::clone(&at));
        thread::spawn(move || {
            if let Some(out) = reply(&packet, &at.0, |host| lookup(host, &at.1)) {
                let _ = udp.send_to(&out, from);
            }
            drop(slot);
        });
    }
}

fn serve_tcp(mut stream: TcpStream, domain: &str, iface: &str) -> io::Result<()> {
    stream.set_read_timeout(Some(TCP_IDLE))?;
    stream.set_write_timeout(Some(TCP_IDLE))?;
    loop {
        let mut len = [0u8; 2];
        stream.read_exact(&mut len)?;
        let mut packet = vec![0u8; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut packet)?;
        let Some(out) = reply(&packet, domain, |host| lookup(host, iface)) else {
            return Ok(());
        };
        stream.write_all(&(out.len() as u16).to_be_bytes())?;
        stream.write_all(&out)?;
    }
}

/// The reply to a plain dns query, with `lookup` asking mdns for a host's addresses; none for what is not a query.
pub fn reply(
    packet: &[u8],
    domain: &str,
    lookup: impl Fn(&str) -> io::Result<Vec<(Ipv4Addr, u32)>>,
) -> Option<Vec<u8>> {
    let query = dns::parse(packet)?;
    let [q] = &query.questions[..] else {
        return Some(dns::answer(&query, dns::FORMERR, &[]));
    };
    let domain: Vec<&str> = domain.trim_end_matches('.').split('.').collect();
    let host = match &q.labels[..] {
        [host, rest @ ..]
            if rest.len() == domain.len()
                && rest
                    .iter()
                    .zip(&domain)
                    .all(|(a, b)| a.eq_ignore_ascii_case(b))
                && is_label(host)
                && q.qclass == 1 =>
        {
            host
        }
        _ => return Some(dns::answer(&query, dns::REFUSED, &[])),
    };
    // the peers have only ipv4 addresses on the tunnel
    if q.qtype != dns::TYPE_A {
        return Some(dns::answer(&query, dns::NOERROR, &[]));
    }
    let out = match lookup(&host.to_ascii_lowercase()) {
        Ok(found) if found.is_empty() => dns::answer(&query, dns::NXDOMAIN, &[]),
        Ok(found) => {
            let found: Vec<_> = found
                .into_iter()
                .map(|(ip, ttl)| (ip, ttl.min(TTL)))
                .collect();
            dns::answer(&query, dns::NOERROR, &found)
        }
        Err(_) => dns::answer(&query, dns::SERVFAIL, &[]),
    };
    Some(out)
}

// a hostname's label, as RFC 1123 has it
fn is_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

// asks the network on iface for host.local, from a port of its own, as a one-shot resolver does
fn lookup(host: &str, iface: &str) -> io::Result<Vec<(Ipv4Addr, u32)>> {
    let ip = addr::ifaces()
        .into_iter()
        .find(|i| i.name == iface)
        .and_then(|i| i.v4.first().map(|&(ip, _)| ip))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("{iface} has no ipv4 address"),
            )
        })?;
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_multicast_if_v4(&ip)?;
    socket.set_multicast_ttl_v4(255)?;
    socket.bind(&SocketAddr::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).into())?;
    let id = RandomState::new().hash_one(Instant::now()) as u16;
    socket.send_to(
        &dns::ask(id, host),
        &SocketAddr::from(SocketAddrV4::new(GROUP, PORT)).into(),
    )?;
    let deadline = Instant::now() + WAIT;
    let mut buf = [MaybeUninit::<u8>::uninit(); 4096];
    while let Some(left) = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
    {
        socket.set_read_timeout(Some(left))?;
        let (len, from) = match socket.recv_from(&mut buf) {
            Ok(got) => got,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if from.as_socket().map(|a| a.port()) != Some(PORT) {
            continue;
        }
        // SAFETY: recv_from wrote the first len bytes
        let packet = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len) };
        let Some(response) = dns::parse_response(packet).filter(|r| r.id == id) else {
            continue;
        };
        let found = dns::addresses(&response, host);
        if !found.is_empty() {
            return Ok(found);
        }
    }
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16, rd: bool) -> Vec<u8> {
        let mut out = vec![
            0x12,
            0x34,
            if rd { 1 } else { 0 },
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend(label.as_bytes());
        }
        out.push(0);
        out.extend(qtype.to_be_bytes());
        out.extend([0, 1]);
        out
    }

    fn rcode(reply: &[u8]) -> u16 {
        u16::from_be_bytes([reply[2], reply[3]]) & 0x000f
    }

    fn addresses_in(reply: &[u8]) -> Vec<(Ipv4Addr, u32)> {
        dns::addresses(&dns::parse_response(reply).unwrap(), "stone")
    }

    const STONE: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 46);

    #[test]
    fn answers_a_host_with_what_mdns_gave_kept_no_longer_than_ten_seconds() {
        let asked = std::cell::RefCell::new(Vec::new());
        let out = reply(
            &query("Stone.internal", dns::TYPE_A, true),
            "internal",
            |h| {
                asked.borrow_mut().push(h.to_string());
                Ok(vec![(STONE, 120)])
            },
        )
        .unwrap();
        assert_eq!(asked.into_inner(), ["stone"]);
        assert_eq!(&out[..2], &[0x12, 0x34]);
        assert_eq!(u16::from_be_bytes([out[2], out[3]]), 0x8500);
        let records = dns::parse_response(&out).unwrap().records;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].labels, ["Stone", "internal"]);
        assert_eq!(
            (records[0].data.as_slice(), records[0].ttl),
            (&STONE.octets()[..], 10)
        );
    }

    #[test]
    fn says_no_such_name_when_mdns_is_silent_and_fails_when_it_cannot_ask() {
        let none = reply(
            &query("ghost.internal", dns::TYPE_A, false),
            "internal",
            |_| Ok(vec![]),
        )
        .unwrap();
        assert_eq!(rcode(&none), dns::NXDOMAIN);
        let failed = reply(
            &query("stone.internal", dns::TYPE_A, false),
            "internal",
            |_| Err(io::ErrorKind::NotFound.into()),
        )
        .unwrap();
        assert_eq!(rcode(&failed), dns::SERVFAIL);
    }

    #[test]
    fn has_nothing_but_a_for_a_host() {
        let out = reply(
            &query("stone.internal", dns::TYPE_AAAA, false),
            "internal",
            |_| panic!("asked mdns"),
        )
        .unwrap();
        assert_eq!(rcode(&out), dns::NOERROR);
        assert!(addresses_in(&out).is_empty());
    }

    #[test]
    fn refuses_other_names() {
        for name in [
            "stone.lan",
            "a.stone.internal",
            "internal",
            "-x.internal",
            "st_one.internal",
        ] {
            let out = reply(&query(name, dns::TYPE_A, false), "internal", |_| {
                panic!("asked mdns")
            })
            .unwrap();
            assert_eq!(rcode(&out), dns::REFUSED, "{name}");
        }
    }

    #[test]
    fn takes_a_domain_of_several_labels_with_or_without_its_dot() {
        for domain in ["home.arpa", "Home.Arpa."] {
            let out = reply(
                &query("stone.home.arpa", dns::TYPE_A, false),
                domain,
                |_| Ok(vec![(STONE, 5)]),
            )
            .unwrap();
            assert_eq!(rcode(&out), dns::NOERROR, "{domain}");
        }
        for name in ["stone.arpa", "stone.x.home.arpa"] {
            let out = reply(&query(name, dns::TYPE_A, false), "home.arpa", |_| {
                panic!("asked mdns")
            })
            .unwrap();
            assert_eq!(rcode(&out), dns::REFUSED, "{name}");
        }
    }

    #[test]
    fn gives_up_a_slot_when_done_and_none_past_the_limit() {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let a = Slot::take(&COUNT, 2).unwrap();
        let b = Slot::take(&COUNT, 2).unwrap();
        assert!(Slot::take(&COUNT, 2).is_none());
        drop(a);
        assert!(Slot::take(&COUNT, 2).is_some());
        drop(b);
        assert_eq!(COUNT.load(Ordering::Acquire), 0);
    }

    #[test]
    fn takes_only_one_question_and_no_responses() {
        let mut two = query("stone.internal", dns::TYPE_A, false);
        two[5] = 2;
        two.extend([0xc0, 12, 0, 1, 0, 1]);
        let out = reply(&two, "internal", |_| panic!("asked mdns")).unwrap();
        assert_eq!(rcode(&out), dns::FORMERR);
        let mut response = query("stone.internal", dns::TYPE_A, false);
        response[2] |= 0x80;
        assert_eq!(reply(&response, "internal", |_| panic!("asked mdns")), None);
    }

    #[test]
    fn a_one_shot_query_asks_for_the_local_name() {
        let q = dns::parse(&dns::ask(9, "stone")).unwrap();
        assert_eq!((q.id, q.rd), (9, false));
        assert_eq!(q.questions[0].labels, ["stone", "local"]);
        assert_eq!(
            (q.questions[0].qtype, q.questions[0].qclass),
            (dns::TYPE_A, 1)
        );
    }
}
