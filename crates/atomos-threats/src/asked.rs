// SPDX-License-Identifier: Apache-2.0

//! A question put to a resolver over UDP, and its answer read (RFC 1035,
//! 4.1): what `atomos dns why` asks a machine's resolver with, and the
//! resolvers the machine asks upstream, to tell a name a feed refuses from
//! one that does not exist.
//!
//! One question, of class IN, recursion desired, its id drawn at random
//! ([`query`]). An answer is held to the id and to being an answer, and
//! read for its code, whether it is said with authority (AA) and whether
//! recursion is said available (RA), and the addresses and texts of its
//! answer section ([`read`]). Every name in it is stepped over -- a
//! compression pointer (4.1.4) ends one -- and nothing is believed of a
//! length it says: a record that runs past the message refuses the whole.
//!
//! The question is sent from a socket connected to the server, which hears
//! nobody else, and sent once again where no answer came within the
//! patience ([`asked`]). The name is sent to that server in the clear, as
//! every DNS question is.

use std::fmt;
use std::fmt::Write as _;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use atomos_cryptography::random;
use atomos_cryptography::tls::Uninterrupted;

use crate::name::Name;

/// The port a resolver answers on.
pub const PORT: u16 = 53;

/// How long an answer is waited for, each time the question is sent.
pub const PATIENCE: Duration = Duration::from_secs(2);

/// How many times the question is sent: once, and once again.
const ATTEMPTS: usize = 2;

/// The header, before the first section.
const HEADER: usize = 12;

/// The largest datagram UDP carries, which a server may answer with.
const LARGEST: usize = 65_535;

/// The most labels a name of 255 bytes has, and a pointer after them.
const MOST_LABELS: usize = 128;

/// The class of the internet.
const CLASS_IN: u16 = 1;

/// What is asked of a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Its IPv4 addresses.
    A,
    /// Its IPv6 addresses.
    Aaaa,
    /// Its texts.
    Txt,
}

impl Kind {
    /// Its type, as a question names it.
    #[must_use]
    pub fn code(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Aaaa => 28,
            Self::Txt => 16,
        }
    }

    /// Its mnemonic, as RFC 1035 and RFC 3596 name it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Txt => "TXT",
        }
    }
}

impl fmt::Display for Kind {
    /// Its mnemonic.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// What a resolver answered, by its response code (RFC 1035, 4.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    /// NOERROR: the name is there, with or without what was asked.
    Answered,
    /// NXDOMAIN: the name does not exist -- or a response policy refuses it.
    Nonexistent,
    /// SERVFAIL: the server could not answer.
    Failed,
    /// REFUSED: the server does not answer this client.
    Refused,
    /// Any other, by its number.
    Other(u8),
}

impl Code {
    /// The code a header's last four bits say.
    #[must_use]
    pub fn of(number: u8) -> Self {
        match number & 0x0F {
            0 => Self::Answered,
            2 => Self::Failed,
            3 => Self::Nonexistent,
            5 => Self::Refused,
            other => Self::Other(other),
        }
    }
}

impl fmt::Display for Code {
    /// Its mnemonic, as `dig` says it: `NXDOMAIN`, or `RCODE 4`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Answered => formatter.write_str("NOERROR"),
            Self::Nonexistent => formatter.write_str("NXDOMAIN"),
            Self::Failed => formatter.write_str("SERVFAIL"),
            Self::Refused => formatter.write_str("REFUSED"),
            Self::Other(number) => write!(formatter, "RCODE {number}"),
        }
    }
}

/// A resolver's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// Its response code.
    pub code: Code,
    /// Whether it is said with authority (AA): a response policy's
    /// refusal of a name is, an answer from the internet is not.
    pub authoritative: bool,
    /// Whether recursion is said available (RA): Unbound says it
    /// unavailable when it refuses a name a policy lists by name
    /// (`rpz-signal-nxdomain-ra`), and available when it refuses an answer
    /// for an address in it, as for a name that does not exist.
    pub recursion: bool,
    /// The IPv4 and IPv6 addresses of its answer section, in order.
    pub addresses: Vec<IpAddr>,
    /// The texts of its answer section, one a record, its strings joined,
    /// each byte that is no printable ASCII written as `\DDD` (RFC 1035,
    /// 5.1).
    pub texts: Vec<String>,
}

/// Why no answer could be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// What came is no answer to the question.
    #[error("what was answered is no DNS answer to the question: {0}")]
    Malformed(&'static str),
    /// Nothing that could be read came.
    #[error("{server} did not answer: {why}")]
    Unanswered {
        /// Who was asked.
        server: SocketAddr,
        /// What happened instead.
        why: String,
    },
}

/// The question `id` puts: `kind` of `name`, of class IN, recursion
/// desired.
#[must_use]
pub fn query(id: u16, name: &Name, kind: Kind) -> Vec<u8> {
    let text = name.as_text();
    let mut message = Vec::with_capacity(HEADER + text.len() + 6);
    message.extend_from_slice(&id.to_be_bytes());
    // QR 0, opcode QUERY, RD 1; one question.
    message.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in text.split('.') {
        // A name's label is 63 bytes at the most (`name::read`).
        message.push(u8::try_from(label.len()).unwrap_or(63));
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&kind.code().to_be_bytes());
    message.extend_from_slice(&CLASS_IN.to_be_bytes());
    message
}

/// The answer to the question `id` that `message` is.
///
/// # Errors
///
/// [`Error::Malformed`] for a message shorter than its header, of another
/// id, that is a question, or whose sections run past its end or say an
/// address of the wrong length.
pub fn read(id: u16, message: &[u8]) -> Result<Answer, Error> {
    let header = message
        .get(..HEADER)
        .ok_or(Error::Malformed("shorter than a header"))?;
    if u16::from_be_bytes([header[0], header[1]]) != id {
        return Err(Error::Malformed("the answer to another question"));
    }
    if header[2] & 0x80 == 0 {
        return Err(Error::Malformed("a question, not an answer"));
    }
    let questions = u16::from_be_bytes([header[4], header[5]]);
    let records = u16::from_be_bytes([header[6], header[7]]);
    let mut answer = Answer {
        code: Code::of(header[3]),
        authoritative: header[2] & 0x04 != 0,
        recursion: header[3] & 0x80 != 0,
        addresses: Vec::new(),
        texts: Vec::new(),
    };
    let mut at = HEADER;
    for _ in 0..questions {
        at = past_name(message, at)? + 4;
    }
    for _ in 0..records {
        at = past_name(message, at)?;
        let fixed = message
            .get(at..at + 10)
            .ok_or(Error::Malformed("a record cut short"))?;
        let kind = u16::from_be_bytes([fixed[0], fixed[1]]);
        let class = u16::from_be_bytes([fixed[2], fixed[3]]);
        let length = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
        let data = message
            .get(at + 10..at + 10 + length)
            .ok_or(Error::Malformed("a record's data past the end"))?;
        at += 10 + length;
        if class != CLASS_IN {
            continue;
        }
        match kind {
            1 => answer.addresses.push(IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(data)
                    .map_err(|_| Error::Malformed("an A of another length"))?,
            ))),
            28 => answer.addresses.push(IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(data)
                    .map_err(|_| Error::Malformed("an AAAA of another length"))?,
            ))),
            16 => answer.texts.push(text(data)?),
            _ => {}
        }
    }
    Ok(answer)
}

/// Where what follows the name at `at` in `message` begins: past its
/// labels, or past the pointer that ends it.
fn past_name(message: &[u8], mut at: usize) -> Result<usize, Error> {
    for _ in 0..MOST_LABELS {
        let length = *message
            .get(at)
            .ok_or(Error::Malformed("a name past the end"))?;
        match length {
            0 => return Ok(at + 1),
            1..=63 => at += 1 + usize::from(length),
            0xC0..=0xFF => {
                return message
                    .get(at + 1)
                    .map(|_| at + 2)
                    .ok_or(Error::Malformed("a pointer cut short"));
            }
            _ => return Err(Error::Malformed("a label of a kind no longer used")),
        }
    }
    Err(Error::Malformed(
        "a name of more labels than 255 bytes hold",
    ))
}

/// A TXT record's strings, joined: each a length and its bytes.
fn text(mut data: &[u8]) -> Result<String, Error> {
    let mut said = String::new();
    while let Some((&length, rest)) = data.split_first() {
        let length = usize::from(length);
        let string = rest
            .get(..length)
            .ok_or(Error::Malformed("a text past its record"))?;
        for &byte in string {
            if byte == b' ' || (byte.is_ascii_graphic() && byte != b'\\') {
                said.push(char::from(byte));
            } else {
                let _ = write!(said, "\\{byte:03}");
            }
        }
        data = &rest[length..];
    }
    Ok(said)
}

/// `kind` of `name`, asked of `server`: sent, and sent once again where no
/// answer came within `within`.
///
/// # Errors
///
/// [`Error::Unanswered`] where no socket could be opened, the question not
/// be sent, the server said it is not there, or nothing came either time;
/// [`Error::Malformed`] for what came that is no answer to it.
pub fn asked(
    server: SocketAddr,
    name: &Name,
    kind: Kind,
    within: Duration,
) -> Result<Answer, Error> {
    let unanswered = |error: std::io::Error| Error::Unanswered {
        server,
        why: error.to_string(),
    };
    let here: SocketAddr = match server {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = UdpSocket::bind(here).map_err(unanswered)?;
    socket.connect(server).map_err(unanswered)?;
    let mut socket = Uninterrupted::new(socket, within);
    // An id nobody on the path can guess; a fixed one where the generator
    // fails, the answer still held to the server the socket is connected to.
    let id = random::public_array::<2>().map_or(0x2A2A, u16::from_be_bytes);
    let question = query(id, name, kind);
    let mut received = vec![0u8; LARGEST];
    let mut sent = 0;
    loop {
        socket.get_ref().send(&question).map_err(unanswered)?;
        sent += 1;
        match socket.received(|socket| socket.recv(&mut received)) {
            Ok(length) => return read(id, &received[..length]),
            Err(error) if error.kind() == ErrorKind::TimedOut && sent < ATTEMPTS => {}
            Err(error) => return Err(unanswered(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr, UdpSocket};

    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::{any, proptest};

    use super::{Answer, Code, Error, Kind, PATIENCE, asked, query, read};
    use crate::name::{self, Name};

    fn named(text: &str) -> Name {
        name::read(text).expect("a name")
    }

    /// An answer to `question`: its id and question echoed, QR set with
    /// `flags`, and `records` -- each its type and data -- under a pointer
    /// to the question's name.
    fn answered(question: &[u8], flags: [u8; 2], records: &[(u16, &[u8])]) -> Vec<u8> {
        let mut message = question[..2].to_vec();
        message.extend_from_slice(&flags);
        message.extend_from_slice(&[0, 1]);
        message.extend_from_slice(
            &u16::try_from(records.len())
                .expect("few records")
                .to_be_bytes(),
        );
        message.extend_from_slice(&[0, 0, 0, 0]);
        message.extend_from_slice(&question[12..]);
        for (kind, data) in records {
            message.extend_from_slice(&[0xC0, 12]);
            message.extend_from_slice(&kind.to_be_bytes());
            message.extend_from_slice(&[0, 1, 0, 0, 0x0E, 0x10]);
            message.extend_from_slice(
                &u16::try_from(data.len())
                    .expect("a short record")
                    .to_be_bytes(),
            );
            message.extend_from_slice(data);
        }
        message
    }

    #[test]
    fn a_question_is_one_name_of_class_in_with_recursion_desired() {
        let question = query(0xBEEF, &named("C2.Example.NET."), Kind::Aaaa);
        assert_eq!(
            question,
            [
                &[0xBE, 0xEF, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0][..],
                b"\x02c2\x07example\x03net\x00",
                &[0, 28, 0, 1],
            ]
            .concat()
        );
        assert_eq!(Kind::A.code(), 1);
        assert_eq!(Kind::Txt.code(), 16);
        assert_eq!(
            [Kind::A, Kind::Aaaa, Kind::Txt].map(|kind| kind.to_string()),
            ["A", "AAAA", "TXT"]
        );
    }

    #[test]
    fn an_answer_says_its_code_flags_addresses_and_texts() {
        let question = query(7, &named("c2.example.net"), Kind::A);
        let mut v6 = [0u8; 16];
        v6[0] = 0x20;
        v6[1] = 0x01;
        v6[15] = 1;
        let message = answered(
            &question,
            [0x81, 0x80],
            &[
                (5, b"\x02cn\xC0\x0C"),
                (1, &[45, 33, 32, 156]),
                (28, &v6),
                (16, b"\x1Asince=1797272714 entries=1\x03 \\\x01"),
            ],
        );
        assert_eq!(
            read(7, &message),
            Ok(Answer {
                code: Code::Answered,
                authoritative: false,
                recursion: true,
                addresses: vec![
                    "45.33.32.156".parse::<IpAddr>().expect("an address"),
                    "2001::1".parse::<IpAddr>().expect("an address"),
                ],
                texts: vec!["since=1797272714 entries=1 \\092\\001".to_owned()],
            })
        );
        // A refusal by name: NXDOMAIN, with authority, without recursion.
        let refused = answered(&question, [0x85, 0x03], &[]);
        let read_refused = read(7, &refused).expect("an answer");
        assert_eq!(
            (
                read_refused.code,
                read_refused.authoritative,
                read_refused.recursion
            ),
            (Code::Nonexistent, true, false)
        );
        // A record of another class is passed over.
        let mut chaos = answered(&question, [0x81, 0x80], &[(1, &[1, 2, 3, 4])]);
        let class = chaos.len() - 4 - 2 - 4 - 2;
        chaos[class] = 3;
        assert_eq!(
            read(7, &chaos).expect("an answer").addresses,
            Vec::<IpAddr>::new()
        );
    }

    #[test]
    fn each_code_is_said_as_dig_says_it() {
        assert_eq!(
            [0, 2, 3, 5, 4, 0x83].map(|number| Code::of(number).to_string()),
            [
                "NOERROR", "SERVFAIL", "NXDOMAIN", "REFUSED", "RCODE 4", "NXDOMAIN"
            ]
        );
    }

    #[test]
    fn what_is_no_answer_to_the_question_is_refused_with_why() {
        let question = query(7, &named("c2.example.net"), Kind::A);
        let refused = |message: &[u8], why: &'static str| {
            assert_eq!(read(7, message), Err(Error::Malformed(why)));
        };
        refused(&question[..11], "shorter than a header");
        refused(
            &answered(
                &query(8, &named("c2.example.net"), Kind::A),
                [0x81, 0x80],
                &[],
            ),
            "the answer to another question",
        );
        refused(&question, "a question, not an answer");
        let whole = answered(&question, [0x81, 0x80], &[(1, &[1, 2, 3, 4])]);
        refused(&whole[..whole.len() - 1], "a record's data past the end");
        refused(&whole[..whole.len() - 8], "a record cut short");
        refused(&whole[..whole.len() - 15], "a pointer cut short");
        refused(&whole[..14], "a name past the end");
        refused(
            &answered(&question, [0x81, 0x80], &[(1, &[1, 2, 3])]),
            "an A of another length",
        );
        refused(
            &answered(&question, [0x81, 0x80], &[(28, &[1, 2, 3, 4])]),
            "an AAAA of another length",
        );
        refused(
            &answered(&question, [0x81, 0x80], &[(16, b"\x05four")]),
            "a text past its record",
        );
        let mut old = answered(&question, [0x81, 0x80], &[]);
        old[12] = 0x40;
        refused(&old, "a label of a kind no longer used");
        let mut endless = answered(&question, [0x81, 0x80], &[]);
        endless.truncate(12);
        endless.extend(std::iter::repeat_n(1u8, 300));
        refused(&endless, "a name of more labels than 255 bytes hold");
    }

    proptest! {
        #[test]
        fn any_message_reads_or_is_refused_and_every_text_is_printable(
            id in any::<u16>(),
            message in proptest::collection::vec(any::<u8>(), 0..600),
        ) {
            let own = message
                .get(..2)
                .map_or(id, |bytes| u16::from_be_bytes([bytes[0], bytes[1]]));
            for id in [id, own] {
                if let Ok(answer) = read(id, &message) {
                    for text in &answer.texts {
                        assert!(text.bytes().all(|byte| byte == b' ' || byte.is_ascii_graphic()));
                    }
                }
            }
        }
    }

    /// A resolver of the test's own on the loopback address `at`, bound to
    /// a port the kernel picks at its own bind (§5d rule 37), that answers
    /// each question as `answering` says -- nothing, where it says none --
    /// for as many questions as `questions`.
    fn resolver(
        at: &str,
        questions: usize,
        answering: fn(usize, &[u8]) -> Option<Vec<u8>>,
    ) -> (SocketAddr, std::thread::JoinHandle<()>) {
        let socket = UdpSocket::bind((at, 0)).expect("a socket");
        let address = socket.local_addr().expect("its address");
        let serving = std::thread::spawn(move || {
            let mut socket =
                atomos_cryptography::tls::Uninterrupted::new(socket, Timeout::Answer.duration());
            let mut question = vec![0u8; 512];
            for asked in 0..questions {
                let (length, client) = socket
                    .received(|socket| socket.recv_from(&mut question))
                    .expect("a question");
                if let Some(answer) = answering(asked, &question[..length]) {
                    socket.get_ref().send_to(&answer, client).expect("answered");
                }
            }
        });
        (address, serving)
    }

    #[test]
    fn a_resolver_is_asked_once_and_again_where_it_did_not_answer() {
        let (server, serving) = resolver("127.0.0.1", 2, |asked, question| {
            (asked == 1).then(|| answered(question, [0x81, 0x80], &[(1, &[45, 33, 32, 156])]))
        });
        let answer = asked(server, &named("c2.example.net"), Kind::A, PATIENCE).expect("answered");
        serving.join().expect("served");
        assert_eq!(
            answer.addresses,
            ["45.33.32.156".parse::<IpAddr>().expect("an address")]
        );

        // Over IPv6 as over IPv4.
        let (server, serving) = resolver("::1", 1, |_, question| Some(question.to_vec()));
        assert_eq!(
            asked(server, &named("c2.example.net"), Kind::A, PATIENCE),
            Err(Error::Malformed("a question, not an answer"))
        );
        serving.join().expect("served");
    }

    #[test]
    fn a_resolver_that_never_answers_is_said_so() {
        let (server, serving) = resolver("127.0.0.1", 2, |_, _| None);
        let Err(Error::Unanswered { server: said, why }) =
            asked(server, &named("c2.example.net"), Kind::Txt, PATIENCE)
        else {
            panic!("answered");
        };
        serving.join().expect("served");
        assert_eq!(said, server);
        assert!(why.contains("nothing arrived"), "{why}");
        // A port nobody answers on is said not to be there at once, by the
        // kernel's own answer: the server is gone, not slow. The port is
        // held meanwhile, and no other test's.
        let (_held, gone) = atomos_testkit::listening::refusing_datagrams();
        let Err(Error::Unanswered { server: said, why }) =
            asked(gone, &named("c2.example.net"), Kind::A, PATIENCE)
        else {
            panic!("answered");
        };
        assert_eq!(said, gone);
        assert!(why.contains("refused"), "{why}");
    }
}
