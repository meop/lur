// answers a one-shot mdns query for this host's name from the querier's own port, as RFC 6762 §6.7 asks: windows'
// own responder answers it only by multicast, which such a querier never hears. full mdns queriers, from 5353, are
// left to the os responder
#![cfg_attr(windows, windows_subsystem = "windows")]

mod addr;
mod dns;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::thread;
use std::time::{Duration, Instant};

const PORT: u16 = 5353;
const GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
// interfaces come and go (dhcp, vpns, a cable): their groups are joined again this often
const REJOIN: Duration = Duration::from_secs(30);

fn main() {
    let v4 = thread::spawn(|| serve(Family::V4));
    let v6 = thread::spawn(|| serve(Family::V6));
    for (family, handle) in [("v4", v4), ("v6", v6)] {
        if let Ok(Err(e)) = handle.join() {
            eprintln!("lur: {family}: {e}");
        }
    }
}

#[derive(Clone, Copy)]
enum Family {
    V4,
    V6,
}

fn bind(family: Family) -> io::Result<Socket> {
    let (domain, addr): (Domain, SocketAddr) = match family {
        Family::V4 => (
            Domain::IPV4,
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORT).into(),
        ),
        Family::V6 => (
            Domain::IPV6,
            SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, PORT, 0, 0).into(),
        ),
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    // the os responder holds 5353 too
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    if let Family::V6 = family {
        socket.set_only_v6(true)?;
    }
    socket.bind(&addr.into())?;
    socket.set_read_timeout(Some(REJOIN))?;
    Ok(socket)
}

fn join(socket: &Socket, family: Family, ifaces: &[addr::Iface]) {
    for i in ifaces {
        // joining a group already joined fails, and is what every pass after the first does
        let _ = match family {
            Family::V4 => match i.v4.first() {
                Some((ip, _)) => socket.join_multicast_v4(&GROUP_V4, ip),
                None => continue,
            },
            Family::V6 if !i.v6.is_empty() => socket.join_multicast_v6(&GROUP_V6, i.index),
            Family::V6 => continue,
        };
    }
}

fn serve(family: Family) -> io::Result<()> {
    let socket = bind(family)?;
    let host = host();
    let mut ifaces = addr::ifaces();
    join(&socket, family, &ifaces);
    let mut joined = Instant::now();
    let mut buf = [MaybeUninit::<u8>::uninit(); 9000];
    loop {
        if joined.elapsed() >= REJOIN {
            ifaces = addr::ifaces();
            join(&socket, family, &ifaces);
            joined = Instant::now();
        }
        let (len, from) = match socket.recv_from(&mut buf) {
            Ok(got) => got,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            // windows reports an earlier send's icmp port unreachable on the next receive
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
            Err(e) => return Err(e),
        };
        let Some((ip, port, scope)) = source(&from) else {
            continue;
        };
        if port == PORT {
            continue;
        }
        // SAFETY: recv_from wrote the first len bytes
        let packet = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len) };
        let Some(query) = dns::parse(packet) else {
            continue;
        };
        let (v4, v6) = addr::answers(&ifaces, ip, scope);
        if let Some(reply) = dns::reply(&query, &host, &v4, &v6) {
            let _ = socket.send_to(&reply, &from);
        }
    }
}

fn source(from: &SockAddr) -> Option<(IpAddr, u16, u32)> {
    match from.as_socket()? {
        SocketAddr::V4(a) => Some((IpAddr::V4(*a.ip()), a.port(), 0)),
        SocketAddr::V6(a) => Some((IpAddr::V6(*a.ip()), a.port(), a.scope_id())),
    }
}

// the name the os responder answers to: the hostname's first label
fn host() -> String {
    let name = gethostname::gethostname().to_string_lossy().into_owned();
    name.split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
}
