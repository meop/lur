// carries the address questions of networks behind this host's nat, such as a vm host's shared network, out to the
// network the host is on, and the answers back in. mdns is link-local, so a guest's question for a lan host's .local
// name never leaves the guest network by itself, while a connection the guest makes to the answer does.
//
// the os responder holds 5353 too, and a unicast datagram to a shared port goes to one socket only: the one bound
// first, whatever interface either is bound to (measured on macos). so no socket here can take one. each network's
// listener is bound to the group's address, which no unicast datagram carries, and its sender is connected to the
// group, which no datagram comes from.
//
// questions are carried out over v6 too, and answered back in over v4: some responders (systemd-resolved) answer a
// question only with the addresses of the family it was asked over, so a v6 address comes back only to a v6 question

use crate::{addr, dns};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::num::NonZeroU32;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

const PORT: u16 = 5353;
const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const GROUP6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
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

// the network this host is on, over v6
struct Link6 {
    index: u32,
    listen: Socket,
    send: Socket,
}

fn shared() -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    Ok(socket)
}

fn shared6() -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(true)?;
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

fn open6(index: u32) -> io::Result<Link6> {
    let on = NonZeroU32::new(index);
    let group: SocketAddr = SocketAddrV6::new(GROUP6, PORT, 0, index).into();
    let listen = shared6()?;
    listen.bind_device_by_index_v6(on)?;
    listen.bind(&group.into())?;
    listen.join_multicast_v6(&GROUP6, index)?;
    let send = shared6()?;
    send.bind_device_by_index_v6(on)?;
    send.set_multicast_if_v6(index)?;
    send.set_multicast_loop_v6(false)?;
    send.set_multicast_hops_v6(255)?;
    send.bind(&SocketAddr::from(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, PORT, 0, 0)).into())?;
    send.connect(&group.into())?;
    Ok(Link6 {
        index,
        listen,
        send,
    })
}

/// `names[0]` is the network this host is on; the rest are the networks behind it.
pub fn run(names: &[String]) -> io::Result<()> {
    let mut links: Vec<Option<Link>> = names.iter().map(|_| None).collect();
    let mut out6: Option<Link6> = None;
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
                .flat_map(|i| {
                    let v4 = i.v4.iter().map(|&(ip, _)| IpAddr::V4(ip));
                    v4.chain(i.v6.iter().map(|&(ip, _)| IpAddr::V6(ip)))
                })
                .collect();
            for (slot, name) in links.iter_mut().zip(names) {
                refresh(slot, name, &ifaces);
            }
            refresh6(&mut out6, &names[0], &ifaces);
            refreshed = Some(Instant::now());
        }
        asked.retain(|_, (at, _)| at.elapsed() < ASKED);

        // a network's slot, and None for the one this host is on over v6
        let mut open: Vec<Option<usize>> = (0..links.len())
            .filter(|&i| links[i].is_some())
            .map(Some)
            .collect();
        if out6.is_some() {
            open.push(None);
        }
        let mut fds: Vec<libc::pollfd> = open
            .iter()
            .map(|&i| libc::pollfd {
                fd: match i {
                    Some(i) => links[i].as_ref().map_or(-1, |l| l.listen.as_raw_fd()),
                    None => out6.as_ref().map_or(-1, |l| l.listen.as_raw_fd()),
                },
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
            let listen = match from_slot {
                Some(i) => links[i].as_ref().map(|l| &l.listen),
                None => out6.as_ref().map(|l| &l.listen),
            };
            let Some(listen) = listen else {
                continue;
            };
            let Ok((len, from)) = listen.recv_from(&mut buf) else {
                continue;
            };
            let Some(from) = from.as_socket() else {
                continue;
            };
            // the os responder's own, and anything not from a responder's port
            if from.port() != PORT || own.contains(&from.ip()) {
                continue;
            }
            // SAFETY: recv_from wrote the first len bytes
            let packet = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len) };
            // v6 comes only from the network this host is on
            let from_slot = from_slot.unwrap_or(0);
            if from_slot == 0 {
                let Some((packet, names)) = dns::carried_answer(packet) else {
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
                        let _ = l.send.send(&packet);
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
                if let Some(out6) = &out6 {
                    let _ = out6.send.send(&query);
                }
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

// opens the v6 sockets of the network this host is on when its interface has come up with a v6 address, or changed
// index, and closes them when it has gone. they are an addition: without them, v4 goes on alone
fn refresh6(slot: &mut Option<Link6>, name: &str, ifaces: &[addr::Iface]) {
    let now = ifaces
        .iter()
        .find(|i| i.name == name && !i.v6.is_empty())
        .map(|i| i.index);
    if now == slot.as_ref().map(|l| l.index) {
        return;
    }
    *slot = None;
    if let Some(index) = now {
        match open6(index) {
            Ok(link) => {
                eprintln!("herald: reflect: {name}: up over v6");
                *slot = Some(link);
            }
            Err(e) => eprintln!("herald: reflect: {name}: v6: {e}"),
        }
    }
}
