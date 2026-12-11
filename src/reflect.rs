// carries the address questions of networks behind this host's nat, such as a vm host's shared network, out to the
// network the host is on, and the answers back in. mdns is link-local, so a guest's question for a lan host's .local
// name never leaves the guest network by itself, while a connection the guest makes to the answer does.
//
// the os responder holds 5353 too, and a unicast datagram to a shared port goes to one socket only: the one bound
// first, whatever interface either is bound to (measured on macos). so no socket here can take one. each network's
// listener is bound to the group's address, which no unicast datagram carries, and its sender is connected to the
// group, which no datagram comes from

use crate::{addr, dns};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::num::NonZeroU32;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

const PORT: u16 = 5353;
const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
// interfaces come and go (a vm network with its last vm, dhcp): they are looked for again this often
const REFRESH: Duration = Duration::from_secs(30);
// RFC 6762 §6: a responder answers within half a second, and a querier asks again a second after
const ASKED: Duration = Duration::from_secs(3);

struct Link {
    index: u32,
    ip: Ipv4Addr,
    listen: Socket,
    send: Socket,
}

fn shared() -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    Ok(socket)
}

fn open(index: u32, ip: Ipv4Addr) -> io::Result<Link> {
    let on = NonZeroU32::new(index);
    let group: SocketAddr = SocketAddrV4::new(GROUP, PORT).into();
    let listen = shared()?;
    listen.bind_device_by_index_v4(on)?;
    listen.bind(&group.into())?;
    listen.join_multicast_v4(&GROUP, &ip)?;
    let send = shared()?;
    send.bind_device_by_index_v4(on)?;
    send.set_multicast_if_v4(&ip)?;
    send.set_multicast_loop_v4(false)?;
    // RFC 6762 §11: a receiver drops mdns sent with any other
    send.set_multicast_ttl_v4(255)?;
    send.bind(&SocketAddr::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORT)).into())?;
    send.connect(&group.into())?;
    Ok(Link {
        index,
        ip,
        listen,
        send,
    })
}

/// `names[0]` is the network this host is on; the rest are the networks behind it.
pub fn run(names: &[String]) -> io::Result<()> {
    let mut links: Vec<Option<Link>> = names.iter().map(|_| None).collect();
    let mut own: Vec<IpAddr> = Vec::new();
    // a name a network behind asked for, when, and which of those networks asked
    let mut asked: HashMap<String, (Instant, Vec<usize>)> = HashMap::new();
    let mut refreshed: Option<Instant> = None;
    let mut buf = [MaybeUninit::<u8>::uninit(); 9000];
    loop {
        if refreshed.is_none_or(|at| at.elapsed() >= REFRESH) {
            let ifaces = addr::ifaces();
            own = ifaces
                .iter()
                .flat_map(|i| i.v4.iter().map(|&(ip, _)| IpAddr::V4(ip)))
                .collect();
            for (slot, name) in links.iter_mut().zip(names) {
                refresh(slot, name, &ifaces);
            }
            refreshed = Some(Instant::now());
        }
        asked.retain(|_, (at, _)| at.elapsed() < ASKED);

        let open: Vec<usize> = (0..links.len()).filter(|&i| links[i].is_some()).collect();
        let mut fds: Vec<libc::pollfd> = open
            .iter()
            .map(|&i| libc::pollfd {
                fd: links[i].as_ref().map_or(-1, |l| l.listen.as_raw_fd()),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        // SAFETY: fds is a live array of fds.len() pollfds
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 1000) };
        if ready < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        for (&from_slot, fd) in open.iter().zip(&fds) {
            if fd.revents & libc::POLLIN == 0 {
                continue;
            }
            let Some(link) = &links[from_slot] else {
                continue;
            };
            let Ok((len, from)) = link.listen.recv_from(&mut buf) else {
                continue;
            };
            let Some(SocketAddr::V4(from)) = from.as_socket() else {
                continue;
            };
            // the os responder's own, and anything not from a responder's port
            if from.port() != PORT || own.contains(&IpAddr::V4(*from.ip())) {
                continue;
            }
            // SAFETY: recv_from wrote the first len bytes
            let packet = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len) };
            if from_slot == 0 {
                let Some(names) = dns::answered(packet) else {
                    continue;
                };
                let mut to: Vec<usize> = names
                    .iter()
                    .filter_map(|n| asked.get(n))
                    .flat_map(|(_, slots)| slots.iter().copied())
                    .collect();
                to.sort_unstable();
                to.dedup();
                for slot in to {
                    if let Some(l) = &links[slot] {
                        let _ = l.send.send(packet);
                    }
                }
            } else if let Some((query, names)) = dns::carried_query(packet) {
                let Some(out) = &links[0] else {
                    continue;
                };
                for name in names {
                    let entry = asked.entry(name).or_insert((Instant::now(), Vec::new()));
                    entry.0 = Instant::now();
                    if !entry.1.contains(&from_slot) {
                        entry.1.push(from_slot);
                    }
                }
                let _ = out.send.send(&query);
            }
        }
    }
}

// opens a network's sockets when its interface has come up, or changed index or address, and closes them when it has
// gone
fn refresh(slot: &mut Option<Link>, name: &str, ifaces: &[addr::Iface]) {
    let now = ifaces
        .iter()
        .find(|i| i.name == name)
        .and_then(|i| i.v4.first().map(|&(ip, _)| (i.index, ip)));
    let had = slot.as_ref().map(|l| (l.index, l.ip));
    if now == had {
        return;
    }
    *slot = None;
    match now {
        None => eprintln!("herald: reflect: {name}: down"),
        Some((index, ip)) => match open(index, ip) {
            Ok(link) => {
                eprintln!("herald: reflect: {name}: up, {ip}");
                *slot = Some(link);
            }
            Err(e) => eprintln!("herald: reflect: {name}: {e}"),
        },
    }
}
