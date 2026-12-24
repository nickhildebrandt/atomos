// SPDX-License-Identifier: Apache-2.0

//! The group a server agrees a key in, read from its hello as it came off
//! the wire (RFC 8446 sections 4.1.3, 4.1.4 and 4.2.8; decision 0066).
//!
//! OpenSSL knows which group it agreed, but the `openssl` crate has no safe
//! accessor for it, and its C function is out of reach of a crate that may
//! not hold `unsafe` (section 3). The server's hello is in the clear in
//! every version of TLS, so the group is read from what the server sent:
//! the records before the first encrypted one, the handshake reassembled
//! across them, a `HelloRetryRequest` passed over for the hello that
//! follows it -- the evidence a client on the wire sees, not the library's
//! word for it.
//!
//! It passes over what OpenSSL's client passes over before the hello, and
//! no more: an alert of the level `warning` (OpenSSL 3.5's
//! `ssl3_read_bytes`, which holds a client to TLS 1.3's stricter rule only
//! once a hello has chosen it), and a `HelloRequest`, an empty handshake
//! message the server may always send (`tls_get_message_header`). The reader
//! is only ever asked of a handshake OpenSSL completed; one it refuses is not
//! taken for a handshake refused (decision 0066).

use std::fmt;

/// A named group of TLS's (RFC 8446 section 4.2.7), by its code point in
/// IANA's registry of TLS Supported Groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Group(pub u16);

/// The names IANA's registry gives the groups a server of today agrees, by
/// their code points: the classical ones, ML-KEM alone, and its hybrids.
const NAMES: [(u16, &str); 16] = [
    (0x0017, "secp256r1"),
    (0x0018, "secp384r1"),
    (0x0019, "secp521r1"),
    (0x001d, "x25519"),
    (0x001e, "x448"),
    (0x0100, "ffdhe2048"),
    (0x0101, "ffdhe3072"),
    (0x0102, "ffdhe4096"),
    (0x0103, "ffdhe6144"),
    (0x0104, "ffdhe8192"),
    (0x0200, "MLKEM512"),
    (0x0201, "MLKEM768"),
    (0x0202, "MLKEM1024"),
    (0x11eb, "SecP256r1MLKEM768"),
    (0x11ec, "X25519MLKEM768"),
    (0x11ed, "SecP384r1MLKEM1024"),
];

impl fmt::Display for Group {
    /// IANA's name, or the code point where the registry's name is not
    /// one this reader knows.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match NAMES.iter().find(|(code, _)| *code == self.0) {
            Some((_, name)) => formatter.write_str(name),
            None => write!(formatter, "0x{:04x}", self.0),
        }
    }
}

/// Why no group was read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// What was heard ends before the server's hello is whole.
    #[error("what the server sent ends before its hello is whole")]
    Cut,
    /// The server answered with a fatal alert where its hello belongs.
    #[error("the server answered with alert {description} where its hello belongs")]
    Alerted {
        /// The alert's description (RFC 8446 section 6).
        description: u8,
    },
    /// A record of a kind that cannot come before the server's hello.
    #[error("a record of content type {kind} came before the server's hello")]
    Unexpected {
        /// Its content type.
        kind: u8,
    },
    /// The hello, or the handshake around it, breaks its own lengths or
    /// the protocol's order.
    #[error("the server's hello is malformed: {why}")]
    Malformed {
        /// What in it is wrong.
        why: &'static str,
    },
}

/// A record's content type: a change of cipher spec, sent between hellos
/// for middleboxes' sake (RFC 8446 appendix D.4).
const CHANGE_CIPHER_SPEC: u8 = 20;

/// A record's content type: an alert.
const ALERT: u8 = 21;

/// A record's content type: the handshake.
const HANDSHAKE: u8 = 22;

/// A handshake message's type: a request for a new handshake, which a
/// server may send at any time and a client in a handshake passes over
/// (RFC 5246 section 7.4.1.1).
const HELLO_REQUEST: u8 = 0;

/// A handshake message's type: the server's hello.
const SERVER_HELLO: u8 = 2;

/// An alert's level that ends nothing before a version is chosen (RFC 5246
/// section 7.2).
const WARNING: u8 = 1;

/// The random a `HelloRetryRequest` carries in place of one: SHA-256 of
/// `HelloRetryRequest` (RFC 8446 section 4.1.3).
const RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// The extension a hello of TLS 1.3 names its version in.
const SUPPORTED_VERSIONS: u16 = 43;

/// The extension that carries the share of a key, and its group.
const KEY_SHARE: u16 = 51;

/// TLS 1.3's version, as `supported_versions` names it.
const TLS13: u16 = 0x0304;

/// What a server's hello said.
enum Said {
    /// A `HelloRetryRequest` -- the random [`RETRY`], and TLS 1.3 selected,
    /// as RFC 8446 section 4.1.4 has every one say: another hello follows
    /// the client's second.
    Retry,
    /// The hello the key is agreed by, and its group, where it names one.
    Final(Option<Group>),
}

/// The group the server agreed a key in, read from `input` -- the bytes it
/// sent, from the first, as far as they were heard: `None` where its hello
/// names none, which is a hello of TLS 1.2 or older (whose group a later,
/// separate message names) or one of TLS 1.3 that resumes a session without
/// a new key.
///
/// Passed over on the way: a change of cipher spec, an alert of the level
/// `warning`, an empty `HelloRequest` -- what OpenSSL's client passes over.
///
/// # Errors
///
/// [`Error`]: what was heard ends before the hello is whole, holds a fatal
/// alert or a record of another kind before it, or breaks its lengths.
pub fn read(input: &[u8]) -> Result<Option<Group>, Error> {
    let mut handshake: Vec<u8> = Vec::new();
    let mut taken = 0;
    let mut rest = input;
    loop {
        // Every whole message the records so far hold, in order.
        while let Some((kind, body, length)) = message(&handshake[taken..]) {
            match (kind, body) {
                (HELLO_REQUEST, []) => taken += length,
                (SERVER_HELLO, _) => match hello(body)? {
                    Said::Retry => taken += length,
                    Said::Final(group) => return Ok(group),
                },
                _ => {
                    return Err(Error::Malformed {
                        why: "a handshake message other than the server's hello came first",
                    });
                }
            }
        }
        let (kind, fragment, after) = record(rest)?;
        rest = after;
        match (kind, fragment) {
            (HANDSHAKE, _) => handshake.extend_from_slice(fragment),
            (CHANGE_CIPHER_SPEC, _) | (ALERT, [WARNING, _]) => {}
            (ALERT, [_, description]) => {
                return Err(Error::Alerted {
                    description: *description,
                });
            }
            (ALERT, _) => {
                return Err(Error::Malformed {
                    why: "an alert that is not two bytes",
                });
            }
            (kind, _) => return Err(Error::Unexpected { kind }),
        }
    }
}

/// The record at the start of `input`: its content type, its fragment and
/// what follows it.
fn record(input: &[u8]) -> Result<(u8, &[u8], &[u8]), Error> {
    let [kind, _, _, high, low, rest @ ..] = input else {
        return Err(Error::Cut);
    };
    let length = usize::from(u16::from_be_bytes([*high, *low]));
    if rest.len() < length {
        return Err(Error::Cut);
    }
    let (fragment, after) = rest.split_at(length);
    Ok((*kind, fragment, after))
}

/// The handshake message at the start of `input`, where it is whole: its
/// type, its body and how many bytes it takes.
fn message(input: &[u8]) -> Option<(u8, &[u8], usize)> {
    let [kind, a, b, c, rest @ ..] = input else {
        return None;
    };
    let length = (usize::from(*a) << 16) | (usize::from(*b) << 8) | usize::from(*c);
    rest.get(..length).map(|body| (*kind, body, 4 + length))
}

/// A cursor over a message's bytes, each read refusing to pass its end.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    /// The next `count` bytes.
    fn take(&mut self, count: usize, why: &'static str) -> Result<&'a [u8], Error> {
        if self.0.len() < count {
            return Err(Error::Malformed { why });
        }
        let (taken, rest) = self.0.split_at(count);
        self.0 = rest;
        Ok(taken)
    }

    /// The next two bytes, as a number.
    fn number(&mut self, why: &'static str) -> Result<u16, Error> {
        let taken = self.take(2, why)?;
        Ok(u16::from_be_bytes([taken[0], taken[1]]))
    }
}

/// What the server's hello `body` says.
fn hello(body: &[u8]) -> Result<Said, Error> {
    let mut cursor = Cursor(body);
    cursor.take(2, "no version")?;
    let random = cursor.take(32, "no random")?;
    let session = cursor.take(1, "no session's length")?[0];
    if session > 32 {
        return Err(Error::Malformed {
            why: "a session longer than 32 bytes",
        });
    }
    cursor.take(usize::from(session), "a session cut short")?;
    cursor.take(3, "no cipher suite and compression")?;
    if cursor.0.is_empty() {
        // No extensions: TLS 1.2 or older, which names no group here -- and
        // no retry, which selects TLS 1.3 in one, whatever its random.
        return Ok(Said::Final(None));
    }
    let length = usize::from(cursor.number("no extensions' length")?);
    if cursor.0.len() != length {
        return Err(Error::Malformed {
            why: "extensions whose length is not the rest of the hello",
        });
    }
    let (mut version, mut group) = (None, None);
    while !cursor.0.is_empty() {
        let kind = cursor.number("an extension cut short")?;
        let length = usize::from(cursor.number("an extension cut short")?);
        let mut data = Cursor(cursor.take(length, "an extension cut short")?);
        match kind {
            SUPPORTED_VERSIONS => version = Some(data.number("no version selected")?),
            // A retry names the group alone; a hello the group and its share.
            KEY_SHARE => group = Some(Group(data.number("a share of no group")?)),
            _ => {}
        }
    }
    // A hello of TLS 1.2 that bears the retry's random is a hello of TLS 1.2
    // all the same: neither it nor its `key_share` is TLS 1.3's.
    Ok(match (version == Some(TLS13), random == RETRY) {
        (true, true) => Said::Retry,
        (true, false) => Said::Final(group),
        (false, _) => Said::Final(None),
    })
}

#[cfg(test)]
mod tests {
    use super::{Error, Group, RETRY, read};

    /// A server's hello of TLS 1.3 for `group`, or a retry where `retry`,
    /// as a handshake message.
    fn hello(group: u16, retry: bool) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(if retry { &RETRY } else { &[7; 32] });
        body.push(32);
        body.extend_from_slice(&[9; 32]);
        body.extend_from_slice(&[0x13, 0x02, 0x00]);
        let mut extensions = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
        extensions.extend_from_slice(&[0x00, 0x33]);
        let [high, low] = group.to_be_bytes();
        if retry {
            extensions.extend_from_slice(&[0x00, 0x02, high, low]);
        } else {
            // The group, then a share of 32 bytes.
            extensions.extend_from_slice(&[0x00, 0x24, high, low, 0x00, 0x20]);
            extensions.extend_from_slice(&[5; 32]);
        }
        let length = u16::try_from(extensions.len()).expect("short");
        body.extend_from_slice(&length.to_be_bytes());
        body.extend_from_slice(&extensions);
        framed(2, &body)
    }

    /// A handshake message of `kind` around `body`.
    fn framed(kind: u8, body: &[u8]) -> Vec<u8> {
        let length = u32::try_from(body.len()).expect("short").to_be_bytes();
        [&[kind], &length[1..], body].concat()
    }

    /// `fragment` as one record of content type `kind`.
    fn record(kind: u8, fragment: &[u8]) -> Vec<u8> {
        let length = u16::try_from(fragment.len()).expect("short").to_be_bytes();
        [&[kind, 0x03, 0x03], &length[..], fragment].concat()
    }

    #[test]
    fn the_group_of_a_hello_of_tls_1_3_is_read_and_named_as_iana_names_it() {
        let heard = [record(22, &hello(0x11ec, false)), record(23, &[1; 40])].concat();
        assert_eq!(read(&heard), Ok(Some(Group(0x11ec))));
        assert_eq!(Group(0x11ec).to_string(), "X25519MLKEM768");
        assert_eq!(Group(0x001d).to_string(), "x25519");
        assert_eq!(Group(0x0017).to_string(), "secp256r1");
        assert_eq!(Group(0x4a4a).to_string(), "0x4a4a");
    }

    #[test]
    fn a_retry_is_passed_over_for_the_hello_after_it() {
        // The retry, a change of cipher spec for middleboxes, then the hello
        // -- split over two records.
        let second = hello(0x0017, false);
        let (first, last) = second.split_at(10);
        let heard = [
            record(22, &hello(0x0017, true)),
            record(20, &[1]),
            record(22, first),
            record(22, last),
        ]
        .concat();
        assert_eq!(read(&heard), Ok(Some(Group(0x0017))));
        // Heard only as far as the retry: the hello is not whole yet.
        assert_eq!(read(&record(22, &hello(0x0017, true))), Err(Error::Cut));
    }

    #[test]
    fn a_hello_of_tls_1_2_names_no_group_whatever_its_random() {
        // With extensions, none selecting TLS 1.3; and with none at all.
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7; 32]);
        body.extend_from_slice(&[0, 0xc0, 0x2c, 0]);
        let bare = body.clone();
        body.extend_from_slice(&[0x00, 0x04, 0xff, 0x01, 0x00, 0x00]);
        assert_eq!(read(&record(22, &framed(2, &body))), Ok(None));
        assert_eq!(read(&record(22, &framed(2, &bare))), Ok(None));
        // The retry's random in a hello that selects no TLS 1.3 -- with no
        // extensions, with some, with a share of a key -- is no retry: the
        // hello is read as the one it is, of TLS 1.2, and names no group.
        let mut retry = vec![0x03, 0x03];
        retry.extend_from_slice(&RETRY);
        retry.extend_from_slice(&[0, 0xc0, 0x2c, 0]);
        assert_eq!(read(&record(22, &framed(2, &retry))), Ok(None));
        let mut shared = retry.clone();
        shared.extend_from_slice(&[0x00, 0x06, 0x00, 0x33, 0x00, 0x02, 0x11, 0xec]);
        let heard = [
            record(22, &framed(2, &shared)),
            record(22, &framed(11, &[0; 3])),
        ]
        .concat();
        assert_eq!(read(&heard), Ok(None));
    }

    #[test]
    fn what_openssl_passes_over_before_the_hello_is_passed_over() {
        // A warning, `unrecognized_name`; a `HelloRequest`; a change of
        // cipher spec -- before the retry, and between it and the hello.
        let warning = record(21, &[1, 112]);
        let request = record(22, &framed(0, &[]));
        let heard = [
            warning.clone(),
            request.clone(),
            record(22, &hello(0x11ec, true)),
            warning,
            record(20, &[1]),
            request,
            record(22, &hello(0x11ec, false)),
        ]
        .concat();
        assert_eq!(read(&heard), Ok(Some(Group(0x11ec))));
        // Several requests in one record, the hello behind them in it.
        let one = [framed(0, &[]), framed(0, &[]), hello(0x001d, false)].concat();
        assert_eq!(read(&record(22, &one)), Ok(Some(Group(0x001d))));
        // A request with a body is no request OpenSSL passes over.
        assert_eq!(
            read(&record(
                22,
                &[framed(0, &[0]), hello(0x001d, false)].concat()
            )),
            Err(Error::Malformed {
                why: "a handshake message other than the server's hello came first"
            })
        );
    }

    #[test]
    fn what_is_no_hello_is_refused_and_said_why() {
        assert_eq!(read(&[]), Err(Error::Cut));
        assert_eq!(read(&[22, 3, 3, 0, 9, 2]), Err(Error::Cut));
        assert_eq!(
            read(&record(21, &[2, 40])),
            Err(Error::Alerted { description: 40 })
        );
        // An alert of any length but two is none, and no close_notify.
        for odd in [&[][..], &[2], &[2, 40, 0]] {
            assert_eq!(
                read(&record(21, odd)),
                Err(Error::Malformed {
                    why: "an alert that is not two bytes"
                })
            );
        }
        assert_eq!(
            read(&record(23, &[1, 2, 3])),
            Err(Error::Unexpected { kind: 23 })
        );
        assert!(matches!(
            read(&record(22, &framed(11, &[0; 4]))),
            Err(Error::Malformed { .. })
        ));
        let malformed = |body: &[u8]| read(&record(22, &framed(2, body)));
        let whole = hello(0x001d, false);
        let body = &whole[4..];
        for (cut, why) in [
            (1, "no version"),
            (20, "no random"),
            (34, "no session's length"),
            (40, "a session cut short"),
            (68, "no cipher suite and compression"),
            (71, "no extensions' length"),
        ] {
            assert_eq!(
                malformed(&body[..cut]),
                Err(Error::Malformed { why }),
                "{cut}"
            );
        }
        let mut long = body.to_vec();
        long[34] = 33;
        assert_eq!(
            malformed(&long),
            Err(Error::Malformed {
                why: "a session longer than 32 bytes"
            })
        );
        let mut short = body.to_vec();
        short.pop();
        assert_eq!(
            malformed(&short),
            Err(Error::Malformed {
                why: "extensions whose length is not the rest of the hello"
            })
        );
        // Extensions whose own lengths overrun, or say too little.
        let extensions = |inner: &[u8]| {
            let mut body = body[..70].to_vec();
            let length = u16::try_from(inner.len()).expect("short");
            body.extend_from_slice(&length.to_be_bytes());
            body.extend_from_slice(inner);
            malformed(&body)
        };
        let cut_short = Err(Error::Malformed {
            why: "an extension cut short",
        });
        assert_eq!(extensions(&[0x00]), cut_short);
        assert_eq!(extensions(&[0x00, 0x2b, 0x00]), cut_short);
        assert_eq!(extensions(&[0x00, 0x2b, 0x00, 0x05, 0x03]), cut_short);
        assert_eq!(
            extensions(&[0x00, 0x2b, 0x00, 0x01, 0x03]),
            Err(Error::Malformed {
                why: "no version selected"
            })
        );
        assert_eq!(
            extensions(&[0x00, 0x33, 0x00, 0x01, 0x00]),
            Err(Error::Malformed {
                why: "a share of no group"
            })
        );
        assert!(Error::Malformed { why: "x" }.to_string().ends_with(": x"));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever a server sends -- it is the one under test -- a group
        /// is read or the bytes refused, and nothing panics. Random bytes
        /// seldom pass a record's header: the fuzz target `read_server_hello`
        /// is what goes deeper.
        #[test]
        fn any_bytes_are_read_or_refused(
            heard in proptest::collection::vec(proptest::num::u8::ANY, 0..400),
        ) {
            let _ = read(&heard);
        }

        /// However the handshake is cut into records, behind a retry or
        /// not, `HelloRequest`s before each hello or not, and whatever
        /// OpenSSL passes over -- a warning, a change of cipher spec --
        /// between the records, the hello's group is the one read.
        #[test]
        fn the_group_is_read_however_the_records_are_cut(
            group in proptest::num::u16::ANY,
            retried in proptest::bool::ANY,
            requests in 0_usize..3,
            cuts in proptest::collection::vec((1_usize..40, 0_u8..3), 0..6),
        ) {
            let requested = framed(0, &[]).repeat(requests);
            let mut handshake = requested.clone();
            if retried {
                handshake.extend(hello(group, true));
                handshake.extend(&requested);
            }
            handshake.extend(hello(group, false));
            let mut heard = Vec::new();
            let mut rest = handshake.as_slice();
            for (cut, between) in cuts {
                let (first, after) = rest.split_at(cut.min(rest.len()));
                if !first.is_empty() {
                    heard.extend(record(22, first));
                }
                match between {
                    1 => heard.extend(record(21, &[1, 112])),
                    2 => heard.extend(record(20, &[1])),
                    _ => {}
                }
                rest = after;
            }
            if !rest.is_empty() {
                heard.extend(record(22, rest));
            }
            proptest::prop_assert_eq!(read(&heard), Ok(Some(Group(group))));
        }
    }
}
