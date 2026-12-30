// SPDX-License-Identifier: Apache-2.0

//! A PPPoE line's facts as the engine's interface carries them (roadmap
//! M21.9, decision 0145): [`write()`], what the engine tells of its line, and
//! [`read`], the reconciler's one reader of it -- one module for both, so
//! that what is written is what is read, held by a round trip of every
//! fact.
//!
//! **Read as a compromised engine may write it.** The engine parses what a
//! concentrator, or anybody on the line's segment, sends; so the reader
//! holds every value to the bounds the client itself keeps, or refuses the
//! fact: a session's number neither 0 nor 0xffff (RFC 2516 section 4), a
//! card's address of six octets, sizes of a PPPoE payload, waits of a day
//! at most, two name servers at most, and every text a peer's words made
//! safe to print by the client -- printable ASCII, [`LONGEST_TEXT`] bytes
//! at most -- or one of the client's own words. A fact that breaks any of
//! it breaks the interface.

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_json::{Map, Value};
use atomos_network_pppoe::{Established, Fact, Failure, Ipv4, Notice, Protocol};
use atomos_pppoe::ppp::Method;
use atomos_pppoe::session::Id;

/// The longest text a fact carries: a peer's words of at most 200 bytes,
/// each escaped to four at most (`\xNN`), as the client makes them safe to
/// print.
pub const LONGEST_TEXT: usize = 4 * 200;

/// The longest wait a fact tells: a day, far above the longest the client
/// waits before dialling again (30 minutes and its spread) and above any
/// round trip; an age is a session's, which a provider ends within a day.
const LONGEST_WAIT: Duration = Duration::from_hours(24);

/// The longest age a fact tells: a year, above any session a provider
/// keeps.
const LONGEST_AGE: Duration = Duration::from_hours(366 * 24);

/// The largest MRU or MTU a fact tells: the larger payload of RFC 4638,
/// Ethernet's 1500.
const LARGEST_UNIT: u16 = 1500;

/// The error tags a concentrator's refusal is named by (RFC 2516 section
/// 5), as the client names them.
const ERROR_TAGS: [&str; 3] = ["Service-Name-Error", "AC-System-Error", "Generic-Error"];

/// A card's hardware address (IEEE 802): six octets.
type Address = [u8; 6];

/// Where a fact breaks the interface: the field.
pub type Broken = &'static str;

/// `fact`, as the interface carries it.
#[must_use]
pub fn write(fact: &Fact) -> Value {
    let mut fields = Map::new();
    let (kind, value) = match fact {
        Fact::Discovered(established) => ("discovered", discovered(established)),
        Fact::Link { mru, mtu } => {
            let mut link = Map::new();
            link.insert("mru".to_owned(), Value::from(*mru));
            link.insert("mtu".to_owned(), Value::from(*mtu));
            ("link", Value::Object(link))
        }
        Fact::Authenticated { method, message } => {
            let mut authenticated = Map::new();
            if let Some(method) = method {
                authenticated.insert("method".to_owned(), write_method(*method));
            }
            authenticated.insert("message".to_owned(), Value::String(message.clone()));
            ("authenticated", Value::Object(authenticated))
        }
        Fact::Ipv4(ipv4) => ("ipv4", write_ipv4(ipv4)),
        Fact::Withdrawn => ("withdrawn", Value::Object(Map::new())),
        Fact::Noted(notice) => ("noted", write_notice(notice)),
        Fact::Ended {
            failure,
            redial,
            age,
        } => {
            let mut ended = Map::new();
            ended.insert("failure".to_owned(), write_failure(failure));
            if let Some(redial) = redial {
                ended.insert("redial".to_owned(), milliseconds(*redial));
            }
            if let Some(age) = age {
                ended.insert("age".to_owned(), milliseconds(*age));
            }
            ("ended", Value::Object(ended))
        }
    };
    fields.insert(kind.to_owned(), value);
    Value::Object(fields)
}

/// The fact `value` tells, read: exactly one of its kinds.
///
/// # Errors
///
/// [`Broken`], naming the field that breaks the interface.
pub fn read(value: &Value) -> Result<Fact, Broken> {
    let fields = value.as_object().ok_or("a line's fact")?;
    let mut kinds = fields.iter();
    let (Some((kind, value)), None) = (kinds.next(), kinds.next()) else {
        return Err("a line's fact");
    };
    match kind.as_str() {
        "discovered" => read_discovered(value).map(Fact::Discovered),
        "link" => {
            let link = only(value, &["mru", "mtu"], &[], "link")?;
            Ok(Fact::Link {
                mru: unit(link, "mru")?,
                mtu: unit(link, "mtu")?,
            })
        }
        "authenticated" => {
            let authenticated = only(value, &["message"], &["method"], "authenticated")?;
            Ok(Fact::Authenticated {
                method: authenticated.get("method").map(read_method).transpose()?,
                message: text(authenticated, "message")?,
            })
        }
        "ipv4" => read_ipv4(value).map(Fact::Ipv4),
        "withdrawn" => only(value, &[], &[], "withdrawn").map(|_| Fact::Withdrawn),
        "noted" => read_notice(value).map(Fact::Noted),
        "ended" => {
            let ended = only(value, &["failure"], &["redial", "age"], "ended")?;
            Ok(Fact::Ended {
                failure: read_failure(ended.get("failure").ok_or("failure")?)?,
                redial: ended
                    .get("redial")
                    .map(|wait| waited(wait, LONGEST_WAIT, "redial"))
                    .transpose()?,
                age: ended
                    .get("age")
                    .map(|age| waited(age, LONGEST_AGE, "age"))
                    .transpose()?,
            })
        }
        _ => Err("a line's fact"),
    }
}

/// `value`'s fields, where it is an object of `required` and of none but
/// them and `optional`.
fn only<'a>(
    value: &'a Value,
    required: &[&str],
    optional: &[&str],
    named: Broken,
) -> Result<&'a Map<String, Value>, Broken> {
    let fields = value.as_object().ok_or(named)?;
    let known = fields
        .keys()
        .all(|key| required.contains(&key.as_str()) || optional.contains(&key.as_str()));
    let whole = required.iter().all(|field| fields.contains_key(*field));
    (known && whole).then_some(fields).ok_or(named)
}

/// `wait` in milliseconds, as the interface counts every wait and age.
fn milliseconds(wait: Duration) -> Value {
    Value::from(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX))
}

/// A wait of milliseconds, `longest` at most.
fn waited(value: &Value, longest: Duration, named: Broken) -> Result<Duration, Broken> {
    value
        .as_u64()
        .map(Duration::from_millis)
        .filter(|wait| *wait <= longest)
        .ok_or(named)
}

/// A card's hardware address, in lower-case hexadecimal.
fn hardware(fields: &Map<String, Value>, named: Broken) -> Result<Address, Broken> {
    fields
        .get(named)
        .and_then(Value::as_str)
        .filter(|told| {
            told.bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .and_then(|told| atomos_hexadecimal::decode::<Vec<u8>>(told).ok())
        .and_then(|octets| Address::try_from(octets).ok())
        .ok_or(named)
}

/// A text made safe to print: printable ASCII, [`LONGEST_TEXT`] at most.
fn text(fields: &Map<String, Value>, named: Broken) -> Result<String, Broken> {
    fields
        .get(named)
        .and_then(Value::as_str)
        .filter(|told| {
            told.len() <= LONGEST_TEXT && told.bytes().all(|byte| (b' '..=b'~').contains(&byte))
        })
        .map(str::to_owned)
        .ok_or(named)
}

/// A count that `T` holds.
fn count<T: TryFrom<u64>>(fields: &Map<String, Value>, named: Broken) -> Result<T, Broken> {
    fields
        .get(named)
        .and_then(Value::as_u64)
        .and_then(|told| T::try_from(told).ok())
        .ok_or(named)
}

/// A session's number: neither 0 nor 0xffff (RFC 2516, section 4).
fn session(fields: &Map<String, Value>) -> Result<Id, Broken> {
    count::<u16>(fields, "session")
        .ok()
        .and_then(Id::new)
        .ok_or("session")
}

/// An MRU or an MTU: 1 to [`LARGEST_UNIT`].
fn unit(fields: &Map<String, Value>, named: Broken) -> Result<u16, Broken> {
    count::<u16>(fields, named)
        .ok()
        .filter(|size| (1..=LARGEST_UNIT).contains(size))
        .ok_or(named)
}

/// An IPv4 address, in its dotted form.
fn address(value: &Value, named: Broken) -> Result<Ipv4Addr, Broken> {
    value
        .as_str()
        .and_then(|told| told.parse().ok())
        .ok_or(named)
}

/// A session a concentrator confirmed.
fn discovered(established: &Established) -> Value {
    let mut fields = Map::new();
    fields.insert("session".to_owned(), Value::from(established.session.get()));
    fields.insert(
        "concentrator".to_owned(),
        Value::String(atomos_hexadecimal::encode(established.concentrator)),
    );
    fields.insert("name".to_owned(), Value::String(established.name.clone()));
    fields.insert(
        "largerPayload".to_owned(),
        Value::Bool(established.larger_payload),
    );
    fields.insert("roundTrip".to_owned(), milliseconds(established.round_trip));
    Value::Object(fields)
}

/// [`discovered`], read.
fn read_discovered(value: &Value) -> Result<Established, Broken> {
    let fields = only(
        value,
        &[
            "session",
            "concentrator",
            "name",
            "largerPayload",
            "roundTrip",
        ],
        &[],
        "discovered",
    )?;
    Ok(Established {
        session: session(fields)?,
        concentrator: hardware(fields, "concentrator")?,
        name: text(fields, "name")?,
        larger_payload: fields
            .get("largerPayload")
            .and_then(Value::as_bool)
            .ok_or("largerPayload")?,
        round_trip: waited(
            fields.get("roundTrip").ok_or("roundTrip")?,
            LONGEST_WAIT,
            "roundTrip",
        )?,
    })
}

/// The address IPCP agreed.
fn write_ipv4(ipv4: &Ipv4) -> Value {
    let mut fields = Map::new();
    fields.insert("local".to_owned(), Value::String(ipv4.local.to_string()));
    if let Some(peer) = ipv4.peer {
        fields.insert("peer".to_owned(), Value::String(peer.to_string()));
    }
    fields.insert(
        "nameServers".to_owned(),
        Value::Array(
            ipv4.name_servers
                .iter()
                .map(|server| Value::String(server.to_string()))
                .collect(),
        ),
    );
    Value::Object(fields)
}

/// [`write_ipv4`], read: two name servers at most, as IPCP asks for
/// (RFC 1877).
fn read_ipv4(value: &Value) -> Result<Ipv4, Broken> {
    let fields = only(value, &["local", "nameServers"], &["peer"], "ipv4")?;
    let servers = fields
        .get("nameServers")
        .and_then(Value::as_array)
        .filter(|servers| servers.len() <= 2)
        .ok_or("nameServers")?;
    Ok(Ipv4 {
        local: address(fields.get("local").ok_or("local")?, "local")?,
        peer: fields
            .get("peer")
            .map(|peer| address(peer, "peer"))
            .transpose()?,
        name_servers: servers
            .iter()
            .map(|server| address(server, "nameServers"))
            .collect::<Result<_, _>>()?,
    })
}

/// A method, by its word -- and its number, for CHAP's algorithm no RFC
/// names and for another protocol.
fn write_method(method: Method) -> Value {
    let mut fields = Map::new();
    let (word, number) = match method {
        Method::Pap => ("pap", None),
        Method::ChapMd5 => ("chapMd5", None),
        Method::MsChapV1 => ("msChapV1", None),
        Method::MsChapV2 => ("msChapV2", None),
        Method::Chap(algorithm) => ("chap", Some(u16::from(algorithm))),
        Method::Eap => ("eap", None),
        Method::Other(protocol) => ("other", Some(protocol)),
    };
    fields.insert("kind".to_owned(), Value::String(word.to_owned()));
    if let Some(number) = number {
        fields.insert("number".to_owned(), Value::from(number));
    }
    Value::Object(fields)
}

/// [`write_method`], read.
fn read_method(value: &Value) -> Result<Method, Broken> {
    let fields = only(value, &["kind"], &["number"], "method")?;
    let number = fields.get("number");
    match (fields.get("kind").and_then(Value::as_str), number) {
        (Some("pap"), None) => Ok(Method::Pap),
        (Some("chapMd5"), None) => Ok(Method::ChapMd5),
        (Some("msChapV1"), None) => Ok(Method::MsChapV1),
        (Some("msChapV2"), None) => Ok(Method::MsChapV2),
        (Some("eap"), None) => Ok(Method::Eap),
        (Some("chap"), Some(_)) => count::<u8>(fields, "number").map(Method::Chap),
        (Some("other"), Some(_)) => count::<u16>(fields, "number").map(Method::Other),
        _ => Err("method"),
    }
}

/// A control protocol's word.
const fn protocol_word(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Lcp => "lcp",
        Protocol::Ipcp => "ipcp",
    }
}

/// [`protocol_word`], read.
fn read_protocol(fields: &Map<String, Value>) -> Result<Protocol, Broken> {
    match fields.get("protocol").and_then(Value::as_str) {
        Some("lcp") => Ok(Protocol::Lcp),
        Some("ipcp") => Ok(Protocol::Ipcp),
        _ => Err("protocol"),
    }
}

/// Why a session ended: its kind's word, and what the kind carries.
fn write_failure(failure: &Failure) -> Value {
    let mut fields = Map::new();
    let mut put = |name: &str, value: Value| {
        fields.insert(name.to_owned(), value);
    };
    let kind = match failure {
        Failure::Stopped => "stopped",
        Failure::NoMd5 => "noMd5",
        Failure::SessionRefused { error, text } => {
            put("error", Value::String((*error).to_owned()));
            put("text", Value::String(text.clone()));
            "sessionRefused"
        }
        Failure::MethodRefused { method } => {
            put("method", write_method(*method));
            "methodRefused"
        }
        Failure::AuthenticationRefused { method, message } => {
            put("method", write_method(*method));
            put("message", Value::String(message.clone()));
            "authenticationRefused"
        }
        Failure::AuthenticationUnanswered { method } => {
            put("method", write_method(*method));
            "authenticationUnanswered"
        }
        Failure::Unanswered { protocol } => {
            put(
                "protocol",
                Value::String(protocol_word(*protocol).to_owned()),
            );
            "unanswered"
        }
        Failure::Unconverged { protocol } => {
            put(
                "protocol",
                Value::String(protocol_word(*protocol).to_owned()),
            );
            "unconverged"
        }
        Failure::Rejected { protocol } => {
            put(
                "protocol",
                Value::String(protocol_word(*protocol).to_owned()),
            );
            "rejected"
        }
        Failure::NoNetwork => "noNetwork",
        Failure::LineDead => "lineDead",
        Failure::LoopedBack => "loopedBack",
        Failure::Terminated { message } => {
            put("message", Value::String(message.clone()));
            "terminated"
        }
        Failure::EndedByConcentrator => "endedByConcentrator",
        Failure::Renewed => "renewed",
        Failure::Ipv6Only => "ipv6Only",
    };
    fields.insert("kind".to_owned(), Value::String(kind.to_owned()));
    Value::Object(fields)
}

/// [`write_failure`], read.
fn read_failure(value: &Value) -> Result<Failure, Broken> {
    let kind = value
        .as_object()
        .and_then(|fields| fields.get("kind"))
        .and_then(Value::as_str)
        .ok_or("failure")?;
    let bare = |failure: Failure| only(value, &["kind"], &[], "failure").map(|_| failure);
    let with = |fields: &[&str]| -> Result<&Map<String, Value>, Broken> {
        let required: Vec<&str> = std::iter::once("kind")
            .chain(fields.iter().copied())
            .collect();
        only(value, &required, &[], "failure")
    };
    let method = |fields: &Map<String, Value>| read_method(fields.get("method").ok_or("method")?);
    match kind {
        "stopped" => bare(Failure::Stopped),
        "noMd5" => bare(Failure::NoMd5),
        "sessionRefused" => {
            let fields = with(&["error", "text"])?;
            Ok(Failure::SessionRefused {
                error: fields
                    .get("error")
                    .and_then(Value::as_str)
                    .and_then(|told| ERROR_TAGS.into_iter().find(|tag| *tag == told))
                    .ok_or("error")?,
                text: text(fields, "text")?,
            })
        }
        "methodRefused" => {
            let fields = with(&["method"])?;
            Ok(Failure::MethodRefused {
                method: method(fields)?,
            })
        }
        "authenticationRefused" => {
            let fields = with(&["method", "message"])?;
            Ok(Failure::AuthenticationRefused {
                method: method(fields)?,
                message: text(fields, "message")?,
            })
        }
        "authenticationUnanswered" => {
            let fields = with(&["method"])?;
            Ok(Failure::AuthenticationUnanswered {
                method: method(fields)?,
            })
        }
        "unanswered" => Ok(Failure::Unanswered {
            protocol: read_protocol(with(&["protocol"])?)?,
        }),
        "unconverged" => Ok(Failure::Unconverged {
            protocol: read_protocol(with(&["protocol"])?)?,
        }),
        "rejected" => Ok(Failure::Rejected {
            protocol: read_protocol(with(&["protocol"])?)?,
        }),
        "noNetwork" => bare(Failure::NoNetwork),
        "lineDead" => bare(Failure::LineDead),
        "loopedBack" => bare(Failure::LoopedBack),
        "terminated" => Ok(Failure::Terminated {
            message: text(with(&["message"])?, "message")?,
        }),
        "endedByConcentrator" => bare(Failure::EndedByConcentrator),
        "renewed" => bare(Failure::Renewed),
        "ipv6Only" => bare(Failure::Ipv6Only),
        _ => Err("failure"),
    }
}

/// Something the client noticed: its kind's word, and what it carries.
fn write_notice(notice: &Notice) -> Value {
    let mut fields = Map::new();
    let mut put = |name: &str, value: Value| {
        fields.insert(name.to_owned(), value);
    };
    let kind = match notice {
        Notice::LeftBehindEnded { session } => {
            put("session", Value::from(session.get()));
            "leftBehindEnded"
        }
        Notice::Refused {
            concentrator,
            error,
            text,
        } => {
            put(
                "concentrator",
                Value::String(atomos_hexadecimal::encode(concentrator)),
            );
            put("error", Value::String((*error).to_owned()));
            put("text", Value::String(text.clone()));
            "refused"
        }
        Notice::EchoRejected => "echoRejected",
        Notice::EchoesUnanswered => "echoesUnanswered",
        Notice::LargerPayloadRefused => "largerPayloadRefused",
        Notice::Ipv6Offered => "ipv6Offered",
        Notice::Identification { message } => {
            put("message", Value::String(message.clone()));
            "identification"
        }
        Notice::TimeRemaining {
            age,
            seconds,
            message,
        } => {
            put("age", milliseconds(*age));
            put("seconds", Value::from(*seconds));
            put("message", Value::String(message.clone()));
            "timeRemaining"
        }
    };
    fields.insert("kind".to_owned(), Value::String(kind.to_owned()));
    Value::Object(fields)
}

/// [`write_notice`], read.
fn read_notice(value: &Value) -> Result<Notice, Broken> {
    let kind = value
        .as_object()
        .and_then(|fields| fields.get("kind"))
        .and_then(Value::as_str)
        .ok_or("noted")?;
    let with = |fields: &[&str]| -> Result<&Map<String, Value>, Broken> {
        let required: Vec<&str> = std::iter::once("kind")
            .chain(fields.iter().copied())
            .collect();
        only(value, &required, &[], "noted")
    };
    match kind {
        "leftBehindEnded" => Ok(Notice::LeftBehindEnded {
            session: session(with(&["session"])?)?,
        }),
        "refused" => {
            let fields = with(&["concentrator", "error", "text"])?;
            Ok(Notice::Refused {
                concentrator: hardware(fields, "concentrator")?,
                error: fields
                    .get("error")
                    .and_then(Value::as_str)
                    .and_then(|told| ERROR_TAGS.into_iter().find(|tag| *tag == told))
                    .ok_or("error")?,
                text: text(fields, "text")?,
            })
        }
        "echoRejected" => with(&[]).map(|_| Notice::EchoRejected),
        "echoesUnanswered" => with(&[]).map(|_| Notice::EchoesUnanswered),
        "largerPayloadRefused" => with(&[]).map(|_| Notice::LargerPayloadRefused),
        "ipv6Offered" => with(&[]).map(|_| Notice::Ipv6Offered),
        "identification" => Ok(Notice::Identification {
            message: text(with(&["message"])?, "message")?,
        }),
        "timeRemaining" => {
            let fields = with(&["age", "seconds", "message"])?;
            Ok(Notice::TimeRemaining {
                age: waited(fields.get("age").ok_or("age")?, LONGEST_AGE, "age")?,
                seconds: count::<u32>(fields, "seconds")?,
                message: text(fields, "message")?,
            })
        }
        _ => Err("noted"),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_json::{Value, json};
    use atomos_network_pppoe::{Established, Fact, Failure, Ipv4, Notice, Protocol};
    use atomos_pppoe::ppp::Method;
    use atomos_pppoe::session::Id;

    use super::{LONGEST_TEXT, read, write};

    const AC: [u8; 6] = [0x52, 0x54, 0, 0, 0x0f, 1];

    fn established() -> Established {
        Established {
            session: Id::fixed::<0x42>(),
            concentrator: AC,
            name: "BRAS-7 \\x00".to_owned(),
            larger_payload: true,
            // Any duration of whole milliseconds; the client's own.
            round_trip: atomos_network_pppoe::RENEWAL_WAIT,
        }
    }

    /// Every method a fact may name.
    const METHODS: [Method; 7] = [
        Method::Pap,
        Method::ChapMd5,
        Method::MsChapV1,
        Method::MsChapV2,
        Method::Chap(0x81),
        Method::Eap,
        Method::Other(0xc025),
    ];

    /// Every kind of notice, each with every field it may carry.
    fn every_notice() -> [Notice; 8] {
        [
            Notice::LeftBehindEnded {
                session: Id::fixed::<7>(),
            },
            Notice::Refused {
                concentrator: AC,
                error: "AC-System-Error",
                text: "busy".to_owned(),
            },
            Notice::EchoRejected,
            Notice::EchoesUnanswered,
            Notice::LargerPayloadRefused,
            Notice::Ipv6Offered,
            Notice::Identification {
                message: "BRAS".to_owned(),
            },
            Notice::TimeRemaining {
                age: atomos_network_pppoe::STABLE,
                seconds: 86_400,
                message: "forced".to_owned(),
            },
        ]
    }

    /// Every kind of failure, each with every field it may carry.
    fn every_failure() -> Vec<Failure> {
        let mut failures = vec![
            Failure::Stopped,
            Failure::NoMd5,
            Failure::SessionRefused {
                error: "Service-Name-Error",
                text: "no".to_owned(),
            },
            Failure::NoNetwork,
            Failure::LineDead,
            Failure::LoopedBack,
            Failure::Terminated {
                message: "bye".to_owned(),
            },
            Failure::EndedByConcentrator,
            Failure::Renewed,
            Failure::Ipv6Only,
        ];
        for method in METHODS {
            failures.extend([
                Failure::MethodRefused { method },
                Failure::AuthenticationRefused {
                    method,
                    message: "wrong".to_owned(),
                },
                Failure::AuthenticationUnanswered { method },
            ]);
        }
        for protocol in [Protocol::Lcp, Protocol::Ipcp] {
            failures.extend([
                Failure::Unanswered { protocol },
                Failure::Unconverged { protocol },
                Failure::Rejected { protocol },
            ]);
        }
        failures
    }

    /// Every kind of fact the client reports, each with every field it
    /// may carry.
    fn every_fact() -> Vec<Fact> {
        let mut facts = vec![
            Fact::Discovered(established()),
            Fact::Link {
                mru: 1492,
                mtu: 1500,
            },
            Fact::Authenticated {
                method: None,
                message: String::new(),
            },
            Fact::Ipv4(Ipv4 {
                local: Ipv4Addr::new(203, 0, 113, 9),
                peer: Some(Ipv4Addr::new(203, 0, 113, 1)),
                name_servers: vec![Ipv4Addr::new(192, 0, 2, 53), Ipv4Addr::new(192, 0, 2, 54)],
            }),
            Fact::Ipv4(Ipv4 {
                local: Ipv4Addr::new(203, 0, 113, 9),
                peer: None,
                name_servers: Vec::new(),
            }),
            Fact::Withdrawn,
        ];
        facts.extend(METHODS.map(|method| Fact::Authenticated {
            method: Some(method),
            message: "welcome".to_owned(),
        }));
        facts.extend(every_notice().map(Fact::Noted));
        for failure in every_failure() {
            facts.push(Fact::Ended {
                failure: failure.clone(),
                redial: Some(crate::hosting::LAST_RESTART),
                age: Some(atomos_network_pppoe::STABLE),
            });
            facts.push(Fact::Ended {
                failure,
                redial: None,
                age: None,
            });
        }
        facts
    }

    /// Verifies: REQ-NET-810. Technique: round trip. Oracle:
    /// invariant (one module writes and reads the interface).
    ///
    /// Every fact the client reports reads back as itself.
    #[test]
    fn every_fact_the_client_reports_reads_back_as_itself() {
        for fact in every_fact() {
            assert_eq!(read(&write(&fact)), Ok(fact.clone()), "{fact:?}");
        }
    }

    /// Verifies: REQ-NET-810. Technique: partition. Oracle:
    /// specification (RFC 2516, section 4; the client's escaping).
    ///
    /// What a compromised engine could write beyond what the client
    /// reports is refused, naming the field.
    #[test]
    fn a_fact_beyond_the_client_s_bounds_breaks_the_interface() {
        let discovered = |session: Value| {
            json!({ "discovered": {
                "session": session, "concentrator": "525400000f01", "name": "ac",
                "largerPayload": false, "roundTrip": 3
            }})
        };
        assert!(read(&discovered(json!(1))).is_ok());
        assert!(read(&discovered(json!(0xfffe))).is_ok());
        for (fact, broken) in [
            (discovered(json!(0)), "session"),
            (discovered(json!(0xffff)), "session"),
            (discovered(json!(0x1_0000)), "session"),
            (
                json!({ "discovered": {
                    "session": 1, "concentrator": "525400000F01", "name": "ac",
                    "largerPayload": false, "roundTrip": 3
                }}),
                "concentrator",
            ),
            (
                json!({ "discovered": {
                    "session": 1, "concentrator": "5254000f01", "name": "ac",
                    "largerPayload": false, "roundTrip": 3
                }}),
                "concentrator",
            ),
            (
                json!({ "discovered": {
                    "session": 1, "concentrator": "525400000f01", "name": "a\u{1b}c",
                    "largerPayload": false, "roundTrip": 3
                }}),
                "name",
            ),
            (
                json!({ "discovered": {
                    "session": 1, "concentrator": "525400000f01", "name": "ac",
                    "largerPayload": false, "roundTrip": 86_400_001
                }}),
                "roundTrip",
            ),
            (json!({ "link": { "mru": 0, "mtu": 1492 } }), "mru"),
            (json!({ "link": { "mru": 1492, "mtu": 1501 } }), "mtu"),
            (json!({ "link": { "mru": 1492 } }), "link"),
            (
                json!({ "link": { "mru": 1492, "mtu": 1492, "more": 1 } }),
                "link",
            ),
            (
                json!({ "ipv4": { "local": "203.0.113.9", "nameServers": ["192.0.2.1", "192.0.2.2", "192.0.2.3"] } }),
                "nameServers",
            ),
            (
                json!({ "ipv4": { "local": "2001:db8::1", "nameServers": [] } }),
                "local",
            ),
            (json!({ "withdrawn": { "why": 1 } }), "withdrawn"),
            (json!({ "noted": { "kind": "nothing" } }), "noted"),
            (
                json!({ "noted": { "kind": "refused", "concentrator": "525400000f01", "error": "Some-Error", "text": "" } }),
                "error",
            ),
            (
                json!({ "ended": { "failure": { "kind": "renewed" }, "redial": 86_400_001 } }),
                "redial",
            ),
            (
                json!({ "ended": { "failure": { "kind": "renewed", "message": "x" } } }),
                "failure",
            ),
            (
                json!({ "ended": { "failure": { "kind": "methodRefused", "method": { "kind": "chap", "number": 256 } } } }),
                "number",
            ),
            (
                json!({ "ended": { "failure": { "kind": "methodRefused", "method": { "kind": "pap", "number": 1 } } } }),
                "method",
            ),
            (
                json!({ "ended": { "failure": { "kind": "unanswered", "protocol": "ipv6cp" } } }),
                "protocol",
            ),
            (
                json!({ "ended": { "failure": { "kind": "gone" } } }),
                "failure",
            ),
            (
                json!({ "link": { "mru": 1, "mtu": 1 }, "withdrawn": {} }),
                "a line's fact",
            ),
            (json!({}), "a line's fact"),
            (json!({ "lease": {} }), "a line's fact"),
            (json!([]), "a line's fact"),
        ] {
            assert_eq!(read(&fact), Err(broken), "{fact}");
        }
    }

    /// Verifies: REQ-NET-810. Technique: partition. Oracle:
    /// specification (RFC 1332; the client's bounds).
    ///
    /// An address of the peer's or of a name server that is none, and an
    /// age beyond the longest a session reaches, are refused naming the
    /// field.
    #[test]
    fn an_address_or_an_age_beyond_its_bounds_breaks_the_interface() {
        for (fact, broken) in [
            (
                json!({ "ipv4": { "local": "203.0.113.9", "peer": "nowhere", "nameServers": [] } }),
                "peer",
            ),
            (
                json!({ "ipv4": { "local": "203.0.113.9", "nameServers": ["192.0.2.1", "one"] } }),
                "nameServers",
            ),
            (
                json!({ "ended": { "failure": { "kind": "renewed" }, "age": 31_622_400_001_u64 } }),
                "age",
            ),
        ] {
            assert_eq!(read(&fact), Err(broken), "{fact}");
        }
    }

    /// Verifies: REQ-NET-810. Technique: boundary. Oracle:
    /// specification (the client's escaping).
    ///
    /// A text of the longest the client makes is read, one byte more is
    /// refused.
    #[test]
    fn a_text_is_read_up_to_the_longest_the_client_makes() {
        let terminated = |length: usize| json!({ "ended": { "failure": { "kind": "terminated", "message": "x".repeat(length) } } });
        assert!(read(&terminated(LONGEST_TEXT)).is_ok());
        assert_eq!(read(&terminated(LONGEST_TEXT + 1)), Err("message"));
    }
}
