// SPDX-License-Identifier: Apache-2.0

//! The world's resolvers, as the prober stands for them on the public network
//! (Q-144): a DNS server (RFC 1035) that answers on the addresses a machine
//! names as its upstream resolvers, and knows what the world says of the names
//! a test asks it about.
//!
//! atomos's own, as every simulator of what is outside the image is
//! (CONTRIBUTING §7). It answers as a recursive resolver of the world does:
//! the address of a name it knows, that a name it does not know does not
//! exist, and nothing for a question it has no answer of that type to -- not
//! a guess, and not an answer to every question, which would pass a claim
//! the world would fail.

use std::net::{Ipv4Addr, UdpSocket};

/// What the world says of the names the claims ask about: the one the
/// machine's resolver is asked to prove it reaches the world with
/// (`dns:reaches/`), whose address has stood since 1993; and one that answers
/// with an address of a private network, as a rebinding attack does, which a
/// resolver that asks only the internet must not pass on
/// (`dns:refuses_rebinding`) -- under `.example`, which no real name is.
const KNOWN: &[(&str, Ipv4Addr)] = &[
    ("a.root-servers.net", Ipv4Addr::new(198, 41, 0, 4)),
    ("rebinding.example", Ipv4Addr::new(192, 168, 1, 5)),
];

/// The header, before the question.
const HEADER: usize = 12;

const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;

/// How long an answer may be kept: an hour, as the world's would be.
const TTL: u32 = 3600;

/// Not found, as a response code.
const NXDOMAIN: u8 = 3;

/// Cannot be understood, as a response code.
const FORMERR: u8 = 1;

/// The answer to a query, or `None` for a message that is no query at all.
pub(crate) fn answer(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < HEADER || query[2] & 0x80 != 0 {
        return None;
    }
    let questions = u16::from_be_bytes([query[4], query[5]]);
    let parsed = (questions == 1).then(|| question(query)).flatten();

    let mut reply = query[..HEADER].to_vec();
    // A response, the query's opcode and its wish for recursion, recursion
    // available: what a recursive resolver of the world says.
    reply[2] = 0x80 | (query[2] & 0x79);
    reply[3] = 0x80;
    reply[6..12].fill(0);
    let Some((name, kind, class, end)) = parsed else {
        reply[3] |= FORMERR;
        reply[4..6].fill(0);
        return Some(reply);
    };
    reply.extend_from_slice(&query[HEADER..end]);

    let known = KNOWN
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(&name))
        .map(|(_, address)| *address);
    match known {
        None => reply[3] |= NXDOMAIN,
        // The name is there; a question of another type gets no answer.
        Some(address) if kind == TYPE_A && class == CLASS_IN => {
            reply[7] = 1;
            reply.extend_from_slice(&[0xc0, 0x0c]);
            reply.extend_from_slice(&TYPE_A.to_be_bytes());
            reply.extend_from_slice(&CLASS_IN.to_be_bytes());
            reply.extend_from_slice(&TTL.to_be_bytes());
            reply.extend_from_slice(&4u16.to_be_bytes());
            reply.extend_from_slice(&address.octets());
        }
        Some(_) => {}
    }
    Some(reply)
}

/// The question of a query: its name, lower case and without the final dot,
/// its type and class, and where it ends.
fn question(query: &[u8]) -> Option<(String, u16, u16, usize)> {
    let mut labels = Vec::new();
    let mut at = HEADER;
    loop {
        let length = usize::from(*query.get(at)?);
        at += 1;
        if length == 0 {
            break;
        }
        // A pointer, or a label longer than a label may be: no question a
        // client sends.
        if length > 63 {
            return None;
        }
        labels.push(String::from_utf8(query.get(at..at + length)?.to_vec()).ok()?);
        at += length;
    }
    let kind = u16::from_be_bytes(query.get(at..at + 2)?.try_into().ok()?);
    let class = u16::from_be_bytes(query.get(at + 2..at + 4)?.try_into().ok()?);
    Some((labels.join(".").to_ascii_lowercase(), kind, class, at + 4))
}

/// Answer on port 53 of `address` until stopped.
///
/// # Errors
///
/// The address or the port could not be had.
pub(crate) fn serve(address: Ipv4Addr) -> Result<(), String> {
    let socket =
        UdpSocket::bind((address, 53)).map_err(|error| format!("{address}:53: {error}"))?;
    let mut query = [0u8; 512];
    loop {
        let (length, from) = socket
            .recv_from(&mut query)
            .map_err(|error| format!("reading: {error}"))?;
        if let Some(reply) = answer(&query[..length]) {
            let _ = socket.send_to(&reply, from);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::answer;

    /// A query for one name, of one type, with recursion wished for.
    fn query(name: &str, kind: u16) -> Vec<u8> {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            query.push(u8::try_from(label.len()).expect("short"));
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&kind.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        query
    }

    #[test]
    fn a_name_the_world_knows_is_answered_with_its_address() {
        let asked = query("A.Root-Servers.NET", 1);
        let reply = answer(&asked).expect("an answer");
        assert_eq!(&reply[..2], &[0x12, 0x34], "the query's id");
        assert_eq!(reply[2] & 0x80, 0x80, "a response");
        assert_eq!(reply[2] & 0x01, 0x01, "recursion as it was wished for");
        assert_eq!(reply[3], 0x80, "recursion available, no error");
        assert_eq!(&reply[4..8], &[0, 1, 0, 1], "one question, one answer");
        assert_eq!(&reply[12..asked.len()], &asked[12..], "the question again");
        assert_eq!(&reply[reply.len() - 4..], &[198, 41, 0, 4]);
    }

    #[test]
    fn the_world_answers_the_rebinding_name_with_a_private_address() {
        let reply = answer(&query("rebinding.example", 1)).expect("an answer");
        assert_eq!(&reply[6..8], &[0, 1], "one answer");
        assert_eq!(&reply[reply.len() - 4..], &[192, 168, 1, 5]);
    }

    #[test]
    fn a_name_the_world_does_not_know_does_not_exist() {
        let reply = answer(&query("nowhere.invalid", 1)).expect("an answer");
        assert_eq!(reply[3] & 0x0f, 3, "NXDOMAIN");
        assert_eq!(&reply[6..8], &[0, 0], "and no answer");
    }

    #[test]
    fn a_known_name_asked_of_another_type_gets_no_answer_and_no_error() {
        // Asked for its IPv6 address, which is not this simulator's to make up.
        let reply = answer(&query("a.root-servers.net", 28)).expect("an answer");
        assert_eq!(reply[3] & 0x0f, 0);
        assert_eq!(&reply[6..8], &[0, 0]);
    }

    #[test]
    fn what_is_no_query_is_not_answered_and_what_cannot_be_read_says_so() {
        let mut response = query("a.root-servers.net", 1);
        response[2] |= 0x80;
        assert_eq!(answer(&response), None, "a response is not asked");
        assert_eq!(answer(&[0x12, 0x34]), None, "nor is half a header");
        let mut truncated = query("a.root-servers.net", 1);
        truncated.truncate(20);
        let reply = answer(&truncated).expect("an answer");
        assert_eq!(reply[3] & 0x0f, 1, "FORMERR");
        let mut two = query("a.root-servers.net", 1);
        two[5] = 2;
        assert_eq!(
            answer(&two).expect("an answer")[3] & 0x0f,
            1,
            "two questions are one too many"
        );
    }
}
