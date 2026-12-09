//! The one-shot query a legacy resolver sends, and the unicast reply RFC 6762 §6.7 owes it.

use std::net::{Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;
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
    pub questions: Vec<Question>,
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
    Some(Query { id, questions })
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
