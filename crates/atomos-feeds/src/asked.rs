// SPDX-License-Identifier: Apache-2.0

//! A question put to a resolver over UDP, and its answer read (RFC 1035,
//! 4.1): what `atomos dns why` asks a machine's resolver with, and the
//! resolvers the machine asks upstream, to tell a name a feed refuses from
//! one that does not exist.
//!
//! One question, of class IN, recursion desired, its id drawn at random
//! ([`query`]). It is asked in one bounded exchange with the server,
//! `atomos-dns-exchange`'s: from a socket connected to the server, which
//! hears nobody else, the answer held to the question's id and question --
//! anything else that comes passed over -- read by atomos-dns's one codec
//! of DNS's wire format (decision 0271), and asked again over TCP where it
//! comes truncated. The question is asked once again where no answer came
//! within the patience ([`asked`]): that second time is this module's
//! policy. An answer is read for its code, whether it is said with
//! authority (AA) and whether recursion is said available (RA), and the
//! addresses and texts of its answer section ([`read`]). The name is sent
//! to that server in the clear, as every DNS question is.
//!
//! Every resolver is asked over IPv4, and only for what IPv4 carries: IPv6
//! is off as a stack on every atomos machine, which has no IPv6 address to
//! ask from, and every resolver a configuration names is an IPv4 address
//! (`dns.upstream`). A record of another type in an answer -- an AAAA
//! among them -- is passed over.

use std::fmt;
use std::fmt::Write as _;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use atomos_cryptography::random;
use atomos_dns::message::{
    CLASS_IN, Data, Flag, Flags, Message, Question, RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_REFUSED,
    RCODE_SERVFAIL, TYPE_A, TYPE_TXT,
};
use atomos_dns_exchange::Unanswered;

use crate::name::Name;

/// How long an answer is waited for, each time the question is asked.
pub const PATIENCE: Duration = Duration::from_secs(2);

/// How many times the question is asked: once, and once again.
const ATTEMPTS: usize = 2;

/// What is asked of a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Its IPv4 addresses.
    A,
    /// Its texts.
    Txt,
}

impl Kind {
    /// Its type, as a question names it.
    #[must_use]
    pub fn code(self) -> u16 {
        match self {
            Self::A => TYPE_A,
            Self::Txt => TYPE_TXT,
        }
    }

    /// Its mnemonic, as RFC 1035 names it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::A => "A",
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
            RCODE_NOERROR => Self::Answered,
            RCODE_SERVFAIL => Self::Failed,
            RCODE_NXDOMAIN => Self::Nonexistent,
            RCODE_REFUSED => Self::Refused,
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
    /// The IPv4 addresses of its answer section, in order.
    pub addresses: Vec<Ipv4Addr>,
    /// The texts of its answer section, one a record, its strings joined,
    /// each byte that is no printable ASCII written as `\DDD` (RFC 1035,
    /// 5.1).
    pub texts: Vec<String>,
}

/// Why no answer could be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// What came with the question's id is no DNS message, or the name no
    /// question carries.
    #[error("what was answered is no DNS answer to the question: {0}")]
    Malformed(atomos_dns::Error),
    /// Nothing that answers the question came.
    #[error("{server} did not answer: {why}")]
    Unanswered {
        /// Who was asked.
        server: SocketAddrV4,
        /// What happened instead.
        why: String,
    },
}

/// The question `id` puts: `kind` of `name`, of class IN, recursion
/// desired.
///
/// # Errors
///
/// [`Error::Malformed`] for a name no question carries, which a name a
/// feed lists never is: its labels and its length are DNS's own.
pub fn query(id: u16, name: &Name, kind: Kind) -> Result<Vec<u8>, Error> {
    let name = name
        .as_text()
        .parse::<atomos_dns::name::Name>()
        .map_err(Error::Malformed)?;
    Message {
        id,
        flags: Flags::default().with(Flag::RecursionDesired, true),
        questions: vec![Question {
            name,
            kind: kind.code(),
            class: CLASS_IN,
        }],
        ..Message::default()
    }
    .bytes()
    .map_err(Error::Malformed)
}

/// What the answer `message` says.
#[must_use]
pub fn read(message: &Message) -> Answer {
    let mut answer = Answer {
        code: Code::of(message.flags.rcode()),
        authoritative: message.flags.has(Flag::Authoritative),
        recursion: message.flags.has(Flag::RecursionAvailable),
        addresses: Vec::new(),
        texts: Vec::new(),
    };
    for record in message
        .answers
        .iter()
        .filter(|record| record.class == CLASS_IN)
    {
        match &record.data {
            Data::Address4(address) => answer.addresses.push(*address),
            Data::Text(strings) => answer.texts.push(text(strings)),
            _ => {}
        }
    }
    answer
}

/// A TXT record's strings, joined, each byte that is no printable ASCII
/// written as `\DDD`.
fn text(strings: &[Vec<u8>]) -> String {
    let mut said = String::new();
    for &byte in strings.iter().flatten() {
        if byte == b' ' || (byte.is_ascii_graphic() && byte != b'\\') {
            said.push(char::from(byte));
        } else {
            let _ = write!(said, "\\{byte:03}");
        }
    }
    said
}

/// `kind` of `name`, asked of `server` from an IPv4 socket: asked, and
/// asked once again where no answer came within `within`.
///
/// # Errors
///
/// [`Error::Unanswered`] where no socket could be opened, the question not
/// be sent, the server said it is not there, or nothing that answers it
/// came either time; [`Error::Malformed`] for an answer with the question's
/// id that is no DNS message.
pub fn asked(
    server: SocketAddrV4,
    name: &Name,
    kind: Kind,
    within: Duration,
) -> Result<Answer, Error> {
    // An id nobody on the path can guess; a fixed one where the generator
    // fails, the answer still held to the server the socket is connected to.
    let id = random::public_array::<2>().map_or(0x2A2A, u16::from_be_bytes);
    let question = query(id, name, kind)?;
    let mut sent = 0;
    loop {
        sent += 1;
        match atomos_dns_exchange::ask(server.into(), &question, Instant::now() + within) {
            Ok(answer) => return Ok(read(&answer.message)),
            Err(Unanswered::Unreached(error))
                if error.kind() == ErrorKind::TimedOut && sent < ATTEMPTS => {}
            Err(Unanswered::Query(error) | Unanswered::Unreadable(error)) => {
                return Err(Error::Malformed(error));
            }
            // What the system said, for a server not reached: that it was
            // not answered, this error says itself.
            Err(error) => {
                let why: &dyn std::error::Error = match &error {
                    Unanswered::Unreached(source) => source,
                    other => other,
                };
                return Err(Error::Unanswered {
                    server,
                    why: atomos_error::said(why),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, UdpSocket};

    use atomos_dns::message::{self, CLASS_IN, Data, Flag, Message, RCODE_NXDOMAIN, Record};
    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::{any, proptest};

    use super::{Answer, Code, Error, Kind, PATIENCE, asked, query, read};
    use crate::name::{self, Name};

    fn named(text: &str) -> Name {
        name::read(text).expect("a name")
    }

    /// The answer to `question` a resolver makes ([`Message::reply_to`]):
    /// recursion available, and `records` of class `class`, each owned by
    /// the question's name.
    fn answer(question: &[u8], class: u16, records: &[Data]) -> Message {
        let asked = message::read(question).expect("a question");
        let mut reply = Message::reply_to(&asked);
        reply.flags = reply.flags.with(Flag::RecursionAvailable, true);
        for data in records {
            reply.answers.push(Record {
                name: asked.questions[0].name.clone(),
                class,
                ttl: 3600,
                data: data.clone(),
            });
        }
        reply
    }

    #[test]
    fn a_question_is_one_name_of_class_in_with_recursion_desired() {
        let question = query(0xBEEF, &named("C2.Example.NET."), Kind::Txt).expect("a question");
        assert_eq!(
            question,
            [
                &[0xBE, 0xEF, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0][..],
                b"\x02c2\x07example\x03net\x00",
                &[0, 16, 0, 1],
            ]
            .concat()
        );
        assert_eq!(Kind::A.code(), 1);
        assert_eq!(
            [Kind::A, Kind::Txt].map(|kind| kind.to_string()),
            ["A", "TXT"]
        );
    }

    #[test]
    fn an_answer_says_its_code_flags_ipv4_addresses_and_texts() {
        let question = query(7, &named("c2.example.net"), Kind::A).expect("a question");
        let given = answer(
            &question,
            CLASS_IN,
            &[
                Data::CanonicalName("cn.c2.example.net".parse().expect("a name")),
                Data::Address4(Ipv4Addr::new(45, 33, 32, 156)),
                Data::Address6(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 1)),
                Data::Text(vec![
                    b"since=1797272714 entries=1".to_vec(),
                    b" \\\x01".to_vec(),
                ]),
            ],
        );
        assert_eq!(
            read(&given),
            Answer {
                code: Code::Answered,
                authoritative: false,
                recursion: true,
                // The AAAA is passed over: IPv6 is off on every atomos
                // machine.
                addresses: vec![Ipv4Addr::new(45, 33, 32, 156)],
                texts: vec!["since=1797272714 entries=1 \\092\\001".to_owned()],
            }
        );
        // A refusal by name: NXDOMAIN, with authority, without recursion.
        let mut refused = answer(&question, CLASS_IN, &[]);
        refused.flags = refused
            .flags
            .with_rcode(RCODE_NXDOMAIN)
            .with(Flag::Authoritative, true)
            .with(Flag::RecursionAvailable, false);
        let read_refused = read(&refused);
        assert_eq!(
            (
                read_refused.code,
                read_refused.authoritative,
                read_refused.recursion
            ),
            (Code::Nonexistent, true, false)
        );
        // A record of another class is passed over: CHAOS.
        let chaos = answer(&question, 3, &[Data::Address4(Ipv4Addr::new(1, 2, 3, 4))]);
        assert_eq!(read(&chaos).addresses, Vec::<Ipv4Addr>::new());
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

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_text_is_said_in_printable_ascii(
            strings in proptest::collection::vec(
                proptest::collection::vec(any::<u8>(), 0..64),
                0..4,
            ),
        ) {
            let question = query(7, &named("c2.example.net"), Kind::Txt).expect("a question");
            let given = answer(&question, CLASS_IN, &[Data::Text(strings)]);
            for text in &read(&given).texts {
                assert!(text.bytes().all(|byte| byte == b' ' || byte.is_ascii_graphic()));
            }
        }
    }

    /// A resolver of the test's own on IPv4's loopback address, bound to a
    /// port the kernel picks at its own bind (§5d rule 37), that answers
    /// each question with the datagrams `answering` says -- none, where it
    /// says none -- for as many questions as `questions`.
    fn resolver(
        questions: usize,
        answering: fn(usize, &[u8]) -> Vec<Vec<u8>>,
    ) -> (SocketAddrV4, std::thread::JoinHandle<()>) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket");
        let SocketAddr::V4(address) = socket.local_addr().expect("its address") else {
            panic!("an IPv4 socket");
        };
        let serving = std::thread::spawn(move || {
            let mut socket =
                atomos_cryptography::tls::Uninterrupted::new(socket, Timeout::Answer.duration());
            let mut question = vec![0u8; 512];
            for asked in 0..questions {
                let (length, client) = socket
                    .received(|socket| socket.recv_from(&mut question))
                    .expect("a question");
                for datagram in answering(asked, &question[..length]) {
                    socket
                        .get_ref()
                        .send_to(&datagram, client)
                        .expect("answered");
                }
            }
        });
        (address, serving)
    }

    /// `question`'s answer, the address 45.33.32.156, as it is sent.
    fn addressed(question: &[u8]) -> Vec<u8> {
        answer(
            question,
            CLASS_IN,
            &[Data::Address4(Ipv4Addr::new(45, 33, 32, 156))],
        )
        .bytes()
        .expect("an answer")
    }

    #[test]
    fn a_resolver_is_asked_once_and_again_where_it_did_not_answer() {
        let (server, serving) = resolver(2, |asked, question| {
            if asked == 1 {
                vec![addressed(question)]
            } else {
                Vec::new()
            }
        });
        let answer = asked(server, &named("c2.example.net"), Kind::A, PATIENCE).expect("answered");
        serving.join().expect("served");
        assert_eq!(answer.addresses, [Ipv4Addr::new(45, 33, 32, 156)]);

        // The question sent back is no answer, and is passed over.
        let (server, serving) = resolver(1, |_, question| {
            vec![question.to_vec(), addressed(question)]
        });
        let answer = asked(server, &named("c2.example.net"), Kind::A, PATIENCE).expect("answered");
        serving.join().expect("served");
        assert_eq!(answer.addresses, [Ipv4Addr::new(45, 33, 32, 156)]);
    }

    #[test]
    fn an_answer_with_the_question_s_id_that_does_not_read_is_refused_with_why() {
        let (server, serving) = resolver(1, |_, question| {
            let mut cut = addressed(question);
            cut.truncate(cut.len() - 1);
            vec![cut]
        });
        let refused = asked(server, &named("c2.example.net"), Kind::A, PATIENCE);
        serving.join().expect("served");
        assert!(
            matches!(&refused, Err(Error::Malformed(error)) if error.fault == atomos_dns::Fault::DataPastEnd),
            "{refused:?}"
        );
    }

    #[test]
    fn a_resolver_that_never_answers_is_said_so() {
        let (server, serving) = resolver(2, |_, _| Vec::new());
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

    /// An answer cut short is asked again over TCP (RFC 7766 section 5),
    /// and an answer there to another query is said so. Technique: error
    /// guessing, a server whose two transports disagree. Oracle:
    /// atomos-dns-exchange's contract (`Unanswered::Unasked`).
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn an_answer_over_tcp_to_another_query_is_said_so() {
        // One port number for both, as a resolver listens: another tried
        // where another test holds the number for UDP.
        let (socket, listener) = (0..16)
            .find_map(|_| {
                let listener =
                    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener");
                let address = listener.local_addr().expect("its address");
                UdpSocket::bind(address)
                    .ok()
                    .map(|socket| (socket, listener))
            })
            .expect("a port number free for both");
        let SocketAddr::V4(server) = socket.local_addr().expect("its address") else {
            panic!("an IPv4 socket");
        };
        let cut = std::thread::spawn(move || {
            let mut question = vec![0_u8; 512];
            let (length, client) = socket.recv_from(&mut question).expect("a question");
            let mut reply = Message::reply_to(&message::read(&question[..length]).expect("one"));
            reply.flags = reply.flags.with(Flag::Truncated, true);
            socket
                .send_to(&reply.bytes().expect("a reply"), client)
                .expect("answered");
        });
        let other = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("a connection");
            let asked = atomos_dns::tcp::read(&mut stream)
                .expect("a query")
                .expect("one before the end");
            let mut reply = Message::reply_to(&message::read(&asked).expect("one"));
            reply.id ^= 1;
            atomos_dns::tcp::write(&mut stream, &reply.bytes().expect("a reply")).expect("sent");
        });
        let Err(Error::Unanswered { server: said, why }) =
            asked(server, &named("c2.example.net"), Kind::A, PATIENCE)
        else {
            panic!("answered");
        };
        cut.join().expect("served");
        other.join().expect("served");
        assert_eq!(said, server);
        assert_eq!(why, "the server answered another query");
    }
}
