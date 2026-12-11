//! The one-shot query a legacy resolver sends, and the unicast reply RFC 6762 §6.7 owes it; which queries and
//! responses a reflector carries; and the plain dns a gateway answers with what it asked mdns.

use std::net::{Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;
pub const NOERROR: u16 = 0;
pub const FORMERR: u16 = 1;
pub const SERVFAIL: u16 = 2;
pub const NXDOMAIN: u16 = 3;
pub const REFUSED: u16 = 5;
// §6.7: a legacy resolver caches what it is given, so the reply's records live no longer than this
const LEGACY_TTL: u32 = 10;

#[derive(Debug, PartialEq)]
pub struct Question {
    pub labels: Vec<String>,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, PartialEq)]
pub struct Query {
    pub id: u16,
    // recursion desired, which a reply repeats
    pub rd: bool,
    pub questions: Vec<Question>,
}

#[derive(Debug, PartialEq)]
pub struct Record {
    pub labels: Vec<String>,
    pub rtype: u16,
    // without mdns's cache-flush bit, the top one
    pub rclass: u16,
    pub ttl: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, PartialEq)]
pub struct Response {
    pub id: u16,
    // every answer, authority and additional record
    pub records: Vec<Record>,
}

pub fn parse(packet: &[u8]) -> Option<Query> {
    let header = packet.get(..12)?;
    let id = u16::from_be_bytes([header[0], header[1]]);
    let flags = u16::from_be_bytes([header[2], header[3]]);
    // a response, or an opcode other than a standard query
    if flags & 0x8000 != 0 || flags & 0x7800 != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([header[4], header[5]]);
    let mut at = 12;
    let mut questions = Vec::new();
    for _ in 0..qdcount {
        let (labels, next) = read_name(packet, at)?;
        let fixed = packet.get(next..next + 4)?;
        questions.push(Question {
            labels,
            qtype: u16::from_be_bytes([fixed[0], fixed[1]]),
            qclass: u16::from_be_bytes([fixed[2], fixed[3]]),
        });
        at = next + 4;
    }
    Some(Query {
        id,
        rd: flags & 0x0100 != 0,
        questions,
    })
}

pub fn parse_response(packet: &[u8]) -> Option<Response> {
    let header = packet.get(..12)?;
    let flags = u16::from_be_bytes([header[2], header[3]]);
    if flags & 0x8000 == 0 || flags & 0x7800 != 0 {
        return None;
    }
    let count = |at: usize| u16::from_be_bytes([header[at], header[at + 1]]) as usize;
    let mut at = 12;
    for _ in 0..count(4) {
        at = read_name(packet, at)?.1 + 4;
    }
    let mut records = Vec::new();
    for _ in 0..count(6) + count(8) + count(10) {
        let (labels, next) = read_name(packet, at)?;
        let fixed = packet.get(next..next + 10)?;
        let len = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        records.push(Record {
            labels,
            rtype: u16::from_be_bytes([fixed[0], fixed[1]]),
            rclass: u16::from_be_bytes([fixed[2], fixed[3]]) & 0x7fff,
            ttl: u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]),
            data: packet.get(next + 10..next + 10 + len)?.to_vec(),
        });
        at = next + 10 + len;
    }
    Some(Response {
        id: u16::from_be_bytes([header[0], header[1]]),
        records,
    })
}

// a name's labels, and where the bytes after it start. a later question may point back at an earlier one's name
fn read_name(packet: &[u8], start: usize) -> Option<(Vec<String>, usize)> {
    let mut labels = Vec::new();
    let mut at = start;
    let mut end = None;
    for _ in 0..128 {
        let len = *packet.get(at)? as usize;
        match len & 0xc0 {
            0x00 if len == 0 => return Some((labels, end.unwrap_or(at + 1))),
            0x00 => {
                let label = packet.get(at + 1..at + 1 + len)?;
                labels.push(String::from_utf8_lossy(label).into_owned());
                at += 1 + len;
            }
            0xc0 => {
                let low = *packet.get(at + 1)? as usize;
                end.get_or_insert(at + 2);
                at = (len & 0x3f) << 8 | low;
            }
            _ => return None,
        }
    }
    None
}

/// The reply to a query for `host`.local, or none when it asks about nothing this host answers.
pub fn reply(query: &Query, host: &str, v4: &[Ipv4Addr], v6: &[Ipv6Addr]) -> Option<Vec<u8>> {
    let ours: Vec<&Question> = query
        .questions
        .iter()
        // the top bit of a question's class asks for a unicast reply, which this is anyway
        .filter(|q| q.qclass & 0x7fff == CLASS_IN && is_host(&q.labels, host))
        .collect();
    let mut answers = Vec::new();
    for q in &ours {
        if matches!(q.qtype, TYPE_A | TYPE_ANY) {
            answers.extend(
                v4.iter()
                    .map(|ip| (&q.labels, TYPE_A, ip.octets().to_vec())),
            );
        }
        if matches!(q.qtype, TYPE_AAAA | TYPE_ANY) {
            answers.extend(
                v6.iter()
                    .map(|ip| (&q.labels, TYPE_AAAA, ip.octets().to_vec())),
            );
        }
    }
    if answers.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(512);
    out.extend(query.id.to_be_bytes());
    // a response, authoritative
    out.extend(0x8400u16.to_be_bytes());
    out.extend((ours.len() as u16).to_be_bytes());
    out.extend((answers.len() as u16).to_be_bytes());
    out.extend([0, 0, 0, 0]);
    // §6.7: the question is repeated, as a conventional dns reply has it
    for q in &ours {
        write_name(&mut out, &q.labels);
        out.extend(q.qtype.to_be_bytes());
        out.extend(CLASS_IN.to_be_bytes());
    }
    // §6.7 and §10.2: no cache-flush bit in a reply to a legacy resolver
    for (labels, rtype, data) in answers {
        write_name(&mut out, labels);
        out.extend(rtype.to_be_bytes());
        out.extend(CLASS_IN.to_be_bytes());
        out.extend(LEGACY_TTL.to_be_bytes());
        out.extend((data.len() as u16).to_be_bytes());
        out.extend(data);
    }
    Some(out)
}

// reflect's, which is unix only
#[cfg_attr(not(unix), allow(dead_code))]
/// A query made fit to carry onto another network, and the names it asks: only when every question asks for the
/// address of a host's `.local` name, and it is not a probe. Only the questions go: the asker's known answers are
/// records of its own network. The unicast-response bit is cleared, since a unicast answer would go to the host that
/// carried the query, not to the one that asked it.
pub fn carried_query(packet: &[u8]) -> Option<(Vec<u8>, Vec<String>)> {
    let header = packet.get(..12)?;
    let flags = u16::from_be_bytes([header[2], header[3]]);
    if flags & 0x8000 != 0 || flags & 0x7800 != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([header[4], header[5]]);
    // a probe claims a name with records in its authority section (RFC 6762 §8.1)
    let nscount = u16::from_be_bytes([header[8], header[9]]);
    if qdcount == 0 || nscount != 0 {
        return None;
    }
    let mut out = packet.to_vec();
    let mut names = Vec::new();
    let mut at = 12;
    for _ in 0..qdcount {
        let (labels, next) = read_name(packet, at)?;
        let fixed = packet.get(next..next + 4)?;
        let qtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let qclass = u16::from_be_bytes([fixed[2], fixed[3]]);
        if qclass & 0x7fff != CLASS_IN || !matches!(qtype, TYPE_A | TYPE_AAAA | TYPE_ANY) {
            return None;
        }
        names.push(host_name(&labels)?);
        out[next + 2] &= 0x7f;
        at = next + 4;
    }
    out.truncate(at);
    out[6..12].fill(0);
    Some((out, names))
}

// reflect's, which is unix only
#[cfg_attr(not(unix), allow(dead_code))]
/// A response made fit to carry onto another network, and the host names it gives addresses for: only its address
/// records go, for host `.local` names, each written out whole. A link-local v6 address is left out, since it names an
/// interface of the network it was answered on. None when no record is left. The cache-flush bit is cleared: a carried
/// answer may hold only some of a name's addresses, and must not flush the rest from a cache.
pub fn carried_answer(packet: &[u8]) -> Option<(Vec<u8>, Vec<String>)> {
    let mut names = Vec::new();
    let mut records = Vec::new();
    for r in parse_response(packet)?.records {
        if r.rclass != CLASS_IN {
            continue;
        }
        let keep = match r.rtype {
            TYPE_A => r.data.len() == 4,
            TYPE_AAAA => <[u8; 16]>::try_from(r.data.as_slice())
                .is_ok_and(|a| !Ipv6Addr::from(a).is_unicast_link_local()),
            _ => false,
        };
        let Some(name) = host_name(&r.labels).filter(|_| keep) else {
            continue;
        };
        if !names.contains(&name) {
            names.push(name);
        }
        records.push(r);
    }
    if records.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(512);
    // id 0, a response, authoritative (RFC 6762 §18)
    out.extend([0, 0, 0x84, 0, 0, 0]);
    out.extend((records.len() as u16).to_be_bytes());
    out.extend([0, 0, 0, 0]);
    for r in records {
        write_name(&mut out, &r.labels);
        out.extend(r.rtype.to_be_bytes());
        out.extend(CLASS_IN.to_be_bytes());
        out.extend(r.ttl.to_be_bytes());
        out.extend((r.data.len() as u16).to_be_bytes());
        out.extend(&r.data);
    }
    Some((out, names))
}

/// A one-shot query for the address of `host`.local, as a legacy resolver sends it (RFC 6762 §6.7).
pub fn ask(id: u16, host: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.extend(id.to_be_bytes());
    out.extend([0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    write_name(&mut out, &[host.to_string(), "local".to_string()]);
    out.extend(TYPE_A.to_be_bytes());
    out.extend(CLASS_IN.to_be_bytes());
    out
}

/// The addresses a reply to `ask` gives for `host`.local, with how long each may be kept.
pub fn addresses(response: &Response, host: &str) -> Vec<(Ipv4Addr, u32)> {
    response
        .records
        .iter()
        .filter(|r| r.rtype == TYPE_A && r.rclass == CLASS_IN && is_host(&r.labels, host))
        .filter_map(|r| {
            Some((
                Ipv4Addr::from(<[u8; 4]>::try_from(r.data.as_slice()).ok()?),
                r.ttl,
            ))
        })
        .collect()
}

/// A plain dns reply to `query`, its question repeated, with `rcode` and the addresses given for its name.
pub fn answer(query: &Query, rcode: u16, addresses: &[(Ipv4Addr, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend(query.id.to_be_bytes());
    // a response, authoritative, no recursion available
    let flags = 0x8400 | if query.rd { 0x0100 } else { 0 } | rcode;
    out.extend(flags.to_be_bytes());
    let question = query.questions.first();
    out.extend(u16::from(question.is_some()).to_be_bytes());
    let addresses = if question.is_some() { addresses } else { &[] };
    out.extend((addresses.len() as u16).to_be_bytes());
    out.extend([0, 0, 0, 0]);
    if let Some(q) = question {
        write_name(&mut out, &q.labels);
        out.extend(q.qtype.to_be_bytes());
        out.extend(q.qclass.to_be_bytes());
        for (ip, ttl) in addresses {
            write_name(&mut out, &q.labels);
            out.extend(TYPE_A.to_be_bytes());
            out.extend(CLASS_IN.to_be_bytes());
            out.extend(ttl.to_be_bytes());
            out.extend(4u16.to_be_bytes());
            out.extend(ip.octets());
        }
    }
    out
}

// reflect's, which is unix only
#[cfg_attr(not(unix), allow(dead_code))]
// a host's .local name, in lower case
fn host_name(labels: &[String]) -> Option<String> {
    match labels {
        [name, local] if local.eq_ignore_ascii_case("local") => {
            Some(format!("{}.local", name.to_ascii_lowercase()))
        }
        _ => None,
    }
}

fn is_host(labels: &[String], host: &str) -> bool {
    matches!(labels, [name, local] if name.eq_ignore_ascii_case(host) && local.eq_ignore_ascii_case("local"))
}

fn write_name(out: &mut Vec<u8>, labels: &[String]) {
    for label in labels {
        out.push(label.len() as u8);
        out.extend(label.as_bytes());
    }
    out.push(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(id: u16, questions: &[(&str, u16, u16)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(id.to_be_bytes());
        out.extend(0u16.to_be_bytes());
        out.extend((questions.len() as u16).to_be_bytes());
        out.extend([0, 0, 0, 0, 0, 0]);
        for (name, qtype, qclass) in questions {
            let labels: Vec<String> = name.split('.').map(String::from).collect();
            write_name(&mut out, &labels);
            out.extend(qtype.to_be_bytes());
            out.extend(qclass.to_be_bytes());
        }
        out
    }

    fn records(reply: &[u8]) -> Vec<(u16, u16, u32, Vec<u8>)> {
        let qd = u16::from_be_bytes([reply[4], reply[5]]);
        let an = u16::from_be_bytes([reply[6], reply[7]]);
        let mut at = 12;
        for _ in 0..qd {
            at = read_name(reply, at).unwrap().1 + 4;
        }
        (0..an)
            .map(|_| {
                at = read_name(reply, at).unwrap().1;
                let r = &reply[at..];
                let len = u16::from_be_bytes([r[8], r[9]]) as usize;
                at += 10 + len;
                (
                    u16::from_be_bytes([r[0], r[1]]),
                    u16::from_be_bytes([r[2], r[3]]),
                    u32::from_be_bytes([r[4], r[5], r[6], r[7]]),
                    r[10..10 + len].to_vec(),
                )
            })
            .collect()
    }

    const V4: [Ipv4Addr; 1] = [Ipv4Addr::new(192, 168, 0, 30)];
    const V6: [Ipv6Addr; 1] = [Ipv6Addr::new(0xfd36, 0, 0, 0, 0, 0, 0, 0x30)];

    #[test]
    fn answers_its_name_with_the_query_id_and_question_echoed() {
        let reply = reply(
            &parse(&query(0x1234, &[("glass.local", TYPE_A, 1)])).unwrap(),
            "glass",
            &V4,
            &V6,
        )
        .unwrap();
        assert_eq!(&reply[..2], &[0x12, 0x34]);
        assert_eq!(&reply[2..4], &[0x84, 0x00]);
        let echoed = parse(&[&[0, 0, 0, 0], &reply[4..]].concat()).unwrap();
        assert_eq!(echoed.questions[0].labels, ["glass", "local"]);
        assert_eq!(records(&reply), [(TYPE_A, 1, 10, vec![192, 168, 0, 30])]);
    }

    #[test]
    fn matches_the_name_in_any_case() {
        let q = parse(&query(1, &[("GLASS.Local", TYPE_A, 1)])).unwrap();
        assert!(reply(&q, "glass", &V4, &V6).is_some());
    }

    #[test]
    fn answers_aaaa_and_any() {
        let q = parse(&query(1, &[("glass.local", TYPE_AAAA, 1)])).unwrap();
        assert_eq!(
            records(&reply(&q, "glass", &V4, &V6).unwrap()),
            [(TYPE_AAAA, 1, 10, V6[0].octets().to_vec())]
        );
        let q = parse(&query(1, &[("glass.local", TYPE_ANY, 1)])).unwrap();
        assert_eq!(records(&reply(&q, "glass", &V4, &V6).unwrap()).len(), 2);
    }

    #[test]
    fn takes_the_unicast_bit_and_never_sets_cache_flush() {
        let q = parse(&query(1, &[("glass.local", TYPE_A, 0x8001)])).unwrap();
        assert_eq!(records(&reply(&q, "glass", &V4, &V6).unwrap())[0].1, 1);
    }

    #[test]
    fn says_nothing_about_other_names_or_types() {
        for (name, qtype) in [
            ("acrylic.local", TYPE_A),
            ("glass.lan", TYPE_A),
            ("glass.local", 16),
        ] {
            let q = parse(&query(1, &[(name, qtype, 1)])).unwrap();
            assert_eq!(reply(&q, "glass", &V4, &V6), None, "{name} {qtype}");
        }
        let q = parse(&query(1, &[("glass.local", TYPE_AAAA, 1)])).unwrap();
        assert_eq!(reply(&q, "glass", &V4, &[]), None);
    }

    #[test]
    fn ignores_responses_and_other_opcodes() {
        let mut packet = query(1, &[("glass.local", TYPE_A, 1)]);
        packet[2] = 0x80;
        assert_eq!(parse(&packet), None);
        packet[2] = 0x28;
        assert_eq!(parse(&packet), None);
    }

    #[test]
    fn follows_a_pointer_to_an_earlier_name() {
        let mut packet = query(1, &[("glass.local", TYPE_A, 1)]);
        packet[5] = 2;
        packet.extend([0xc0, 12, 0, 28, 0, 1]);
        let q = parse(&packet).unwrap();
        assert_eq!(
            q.questions[1],
            Question {
                labels: vec!["glass".into(), "local".into()],
                qtype: TYPE_AAAA,
                qclass: 1
            }
        );
    }

    fn response(questions: &[&str], records: &[(&str, u16, u16, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(0u16.to_be_bytes());
        out.extend(0x8400u16.to_be_bytes());
        out.extend((questions.len() as u16).to_be_bytes());
        out.extend((records.len() as u16).to_be_bytes());
        out.extend([0, 0, 0, 0]);
        for name in questions {
            let labels: Vec<String> = name.split('.').map(String::from).collect();
            write_name(&mut out, &labels);
            out.extend([0, 1, 0, 1]);
        }
        for (name, rtype, rclass, data) in records {
            let labels: Vec<String> = name.split('.').map(String::from).collect();
            write_name(&mut out, &labels);
            out.extend(rtype.to_be_bytes());
            out.extend(rclass.to_be_bytes());
            out.extend(120u32.to_be_bytes());
            out.extend((data.len() as u16).to_be_bytes());
            out.extend(*data);
        }
        out
    }

    #[test]
    fn carries_address_questions_with_the_unicast_bit_cleared() {
        let packet = query(
            7,
            &[
                ("Stone.local", TYPE_A, 0x8001),
                ("stone.local", TYPE_AAAA, 1),
            ],
        );
        let (out, names) = carried_query(&packet).unwrap();
        assert_eq!(names, ["stone.local", "stone.local"]);
        let carried = parse(&out).unwrap();
        assert_eq!(carried.id, 7);
        assert!(carried.questions.iter().all(|q| q.qclass == 1));
        assert_eq!(out.len(), packet.len());
    }

    #[test]
    fn carries_only_the_questions_and_no_probes() {
        let mut known = query(1, &[("stone.local", TYPE_A, 1)]);
        let questions = known.len();
        known[7] = 1;
        write_name(&mut known, &["stone".into(), "local".into()]);
        known.extend([0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 192, 168, 64, 9]);
        let (out, _) = carried_query(&known).unwrap();
        assert_eq!(out.len(), questions);
        assert_eq!(&out[6..12], &[0; 6]);
        let mut probe = known.clone();
        probe[7] = 0;
        probe[9] = 1;
        assert_eq!(carried_query(&probe), None);
    }

    #[test]
    fn leaves_service_browsing_and_other_names_alone() {
        for (name, qtype) in [
            ("_delish._udp.local", 12),
            ("stone.local", 16),
            ("stone.lan", TYPE_A),
            ("a.stone.local", TYPE_A),
        ] {
            assert_eq!(
                carried_query(&query(1, &[(name, qtype, 1)])),
                None,
                "{name}"
            );
        }
        let mixed = query(
            1,
            &[("stone.local", TYPE_A, 1), ("_delish._udp.local", 12, 1)],
        );
        assert_eq!(carried_query(&mixed), None);
        assert_eq!(carried_query(&query(1, &[])), None);
        let mut answer = query(1, &[("stone.local", TYPE_A, 1)]);
        answer[2] = 0x84;
        assert_eq!(carried_query(&answer), None);
    }

    #[test]
    fn carries_a_responses_addresses_alone() {
        let lan6 = [0x26, 0, 0x17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x2e];
        let mut link6 = [0u8; 16];
        link6[..2].copy_from_slice(&[0xfe, 0x80]);
        link6[15] = 1;
        let packet = response(
            &[],
            &[
                ("Stone.local", TYPE_A, 0x8001, &[192, 168, 0, 46]),
                ("stone.local", TYPE_AAAA, 0x8001, &lan6),
                ("stone.local", TYPE_AAAA, 0x8001, &link6),
                ("_delish._udp.local", 12, 1, &[0]),
                ("glass.local", TYPE_A, 1, &[192, 168, 0, 47]),
                ("glass.local", TYPE_A, 1, &[1, 2, 3]),
            ],
        );
        let (out, names) = carried_answer(&packet).unwrap();
        assert_eq!(names, ["stone.local", "glass.local"]);
        let carried = parse_response(&out).unwrap();
        assert_eq!(carried.id, 0);
        let kept: Vec<(u16, &[u8])> = carried
            .records
            .iter()
            .map(|r| (r.rtype, r.data.as_slice()))
            .collect();
        assert_eq!(
            kept,
            [
                (TYPE_A, &[192, 168, 0, 46][..]),
                (TYPE_AAAA, &lan6[..]),
                (TYPE_A, &[192, 168, 0, 47][..]),
            ]
        );
        // no record keeps the cache-flush bit: none of the carried bytes is the class 0x8001
        assert!(out[12..].windows(2).all(|w| w != [0x80, 0x01]));
    }

    #[test]
    fn skips_a_responses_questions_and_takes_no_queries() {
        let packet = response(
            &["stone.local"],
            &[("stone.local", TYPE_A, 1, &[1, 2, 3, 4])],
        );
        assert_eq!(carried_answer(&packet).unwrap().1, ["stone.local"]);
        assert_eq!(
            carried_answer(&query(1, &[("stone.local", TYPE_A, 1)])),
            None
        );
        let none = response(&[], &[("_delish._udp.local", 12, 1, &[0])]);
        assert_eq!(carried_answer(&none), None);
    }

    #[test]
    fn refuses_a_response_cut_short() {
        let packet = response(&[], &[("stone.local", TYPE_A, 1, &[1, 2, 3, 4])]);
        for len in 0..packet.len() {
            assert_eq!(carried_answer(&packet[..len]), None, "{len}");
        }
    }

    #[test]
    fn refuses_truncated_and_looping_packets() {
        let packet = query(1, &[("glass.local", TYPE_A, 1)]);
        for len in 0..packet.len() {
            assert_eq!(parse(&packet[..len]), None, "{len}");
        }
        let mut looping = query(1, &[]);
        looping[5] = 1;
        looping.extend([0xc0, 12]);
        assert_eq!(parse(&looping), None);
    }
}
