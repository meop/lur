//! This host's interfaces, and which of its addresses answer a querier: those of the interface it asked on.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Default)]
pub struct Iface {
    pub name: String,
    pub index: u32,
    pub v4: Vec<(Ipv4Addr, u8)>,
    pub v6: Vec<(Ipv6Addr, u8)>,
}

pub fn ifaces() -> Vec<Iface> {
    let mut out: Vec<Iface> = Vec::new();
    for i in if_addrs::get_if_addrs().unwrap_or_default() {
        if i.is_loopback() || !i.is_oper_up() {
            continue;
        }
        let Some(index) = i.index else { continue };
        let at = match out.iter().position(|o| o.index == index) {
            Some(at) => at,
            None => {
                out.push(Iface {
                    name: i.name.clone(),
                    index,
                    ..Default::default()
                });
                out.len() - 1
            }
        };
        match i.addr {
            if_addrs::IfAddr::V4(a) => out[at].v4.push((a.ip, a.prefixlen)),
            if_addrs::IfAddr::V6(a) => out[at].v6.push((a.ip, a.prefixlen)),
        }
    }
    out
}

/// The addresses to answer `from` with: the interface a link-local querier names by its scope, else the one whose
/// network holds it. A link-local v6 address is left out, since it means nothing without the scope a reply cannot carry.
pub fn answers(ifaces: &[Iface], from: IpAddr, scope: u32) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    let on = ifaces.iter().find(|i| match from {
        IpAddr::V6(ip) if ip.is_unicast_link_local() => i.index == scope,
        IpAddr::V4(ip) => {
            i.v4.iter()
                .any(|&(net, len)| within(ip.to_bits(), net.to_bits(), len, 32))
        }
        IpAddr::V6(ip) => {
            i.v6.iter()
                .any(|&(net, len)| within(ip.to_bits(), net.to_bits(), len, 128))
        }
    });
    let Some(on) = on else {
        return (Vec::new(), Vec::new());
    };
    let v4 = on.v4.iter().map(|&(ip, _)| ip).collect();
    let v6 = on
        .v6
        .iter()
        .map(|&(ip, _)| ip)
        .filter(|ip| !ip.is_unicast_link_local())
        .collect();
    (v4, v6)
}

fn within<T>(ip: T, net: T, len: u8, bits: u32) -> bool
where
    T: Copy + std::ops::Shr<u32, Output = T> + PartialEq,
{
    let shift = bits - u32::from(len).min(bits);
    shift == bits || ip >> shift == net >> shift
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lan() -> Vec<Iface> {
        vec![
            Iface {
                name: "en0".into(),
                index: 7,
                v4: vec![(Ipv4Addr::new(192, 168, 0, 30), 24)],
                v6: vec![
                    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x30), 64),
                    (Ipv6Addr::new(0xfd36, 0, 0, 0, 0, 0, 0, 0x30), 64),
                ],
            },
            Iface {
                name: "lxcbr0".into(),
                index: 9,
                v4: vec![(Ipv4Addr::new(10, 0, 3, 5), 24)],
                v6: vec![],
            },
        ]
    }

    #[test]
    fn answers_with_the_interface_whose_network_holds_the_querier() {
        let (v4, v6) = answers(&lan(), "192.168.0.20".parse().unwrap(), 0);
        assert_eq!(v4, [Ipv4Addr::new(192, 168, 0, 30)]);
        assert_eq!(v6, [Ipv6Addr::new(0xfd36, 0, 0, 0, 0, 0, 0, 0x30)]);
        let (v4, v6) = answers(&lan(), "10.0.3.1".parse().unwrap(), 0);
        assert_eq!(v4, [Ipv4Addr::new(10, 0, 3, 5)]);
        assert!(v6.is_empty());
    }

    #[test]
    fn finds_a_link_local_querier_by_its_scope() {
        let (v4, _) = answers(&lan(), "fe80::20".parse().unwrap(), 7);
        assert_eq!(v4, [Ipv4Addr::new(192, 168, 0, 30)]);
        let (v4, _) = answers(&lan(), "fe80::20".parse().unwrap(), 9);
        assert_eq!(v4, [Ipv4Addr::new(10, 0, 3, 5)]);
    }

    #[test]
    fn finds_a_v6_querier_by_its_prefix() {
        let (v4, _) = answers(&lan(), "fd36::20".parse().unwrap(), 0);
        assert_eq!(v4, [Ipv4Addr::new(192, 168, 0, 30)]);
    }

    #[test]
    fn says_nothing_to_a_querier_on_no_network_of_ours() {
        assert_eq!(
            answers(&lan(), "172.16.0.1".parse().unwrap(), 0),
            (vec![], vec![])
        );
    }
}
