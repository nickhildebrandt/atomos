// SPDX-License-Identifier: Apache-2.0

//! What an SSH server says before any key is agreed, as the SSH auditor
//! reads it: its identification (RFC 4253, section 4.2) and its first
//! message, `SSH_MSG_KEXINIT` (section 7.1), in the first binary packet
//! (section 6), which is sent in the clear. The server is the one under
//! test, and may send anything; the reading ends in its [`Offer`] or in why
//! it is [`Unheard`], and never reads more than its bounds. Fuzzed as
//! `read_ssh_offer` (CONTRIBUTING §7).

use std::io::{BufRead, BufReader, Read, Write};

use atomos_cryptography::ssh::wire::Reader;

/// The longest line a server may send before its first packet, its line
/// end included: RFC 4253 section 4.2's bound on the identification,
/// applied to every line before it too -- stricter than OpenSSH's client,
/// which reads such a line up to 8 KiB; a server that sends a longer one is
/// not audited.
pub const LONGEST_LINE: usize = 255;

/// How many lines a server may send before its identification: OpenSSH's
/// own client's bound (`SSH_MAX_PRE_BANNER_LINES`).
pub const LINES_BEFORE: usize = 1024;

/// The longest first packet read, its length field and all: the total
/// every implementation must take (RFC 4253, section 6.1). Before any key is
/// agreed a packet carries no MAC.
pub const LONGEST_PACKET: u32 = 35_000;

/// The shortest packet, its length field and all (RFC 4253, section 6).
const SHORTEST_PACKET: u32 = 16;

/// What a packet's length, its length field and all, is a multiple of
/// before any cipher is agreed (RFC 4253, section 6).
const BLOCK: u32 = 8;

/// The least padding a packet carries (RFC 4253, section 6).
const LEAST_PADDING: u8 = 4;

/// `SSH_MSG_KEXINIT`'s number (RFC 4250, section 4.1.2).
pub const SSH_MSG_KEXINIT: u8 = 20;

/// The bytes of the random cookie an `SSH_MSG_KEXINIT` starts with.
const COOKIE: usize = 16;

/// What a server offers a client, before any key is agreed: its
/// identification and the algorithms of its `SSH_MSG_KEXINIT`, each list in
/// the server's order of preference. Where a list has a direction, the
/// first is the client's to the server's and the second the server's to
/// the client's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// Its identification line, without its line end:
    /// `SSH-<protocol>-<software>`, a space and comments after it where it
    /// says any.
    pub identification: String,
    /// Its key exchange methods, and the names RFC 8308 and OpenSSH put
    /// among them to say what the side does (`ext-info-s`,
    /// `kex-strict-s-v00@openssh.com`).
    pub key_exchange: Vec<String>,
    /// The algorithms of the host keys it can show.
    pub host_keys: Vec<String>,
    /// Its ciphers, each way.
    pub ciphers: [Vec<String>; 2],
    /// Its MACs, each way.
    pub macs: [Vec<String>; 2],
    /// Its compression, each way.
    pub compression: [Vec<String>; 2],
}

impl Offer {
    /// The protocol its identification names: `2.0`, or `1.99` for a
    /// server that speaks SSH 1 beside it (RFC 4253, section 5.1).
    #[must_use]
    pub fn protocol(&self) -> &str {
        protocol_of(&self.identification).unwrap_or_default()
    }
}

atomos_error::error! {
    /// Why a server's offer was not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unheard {
        /// The connection ended before the offer was whole.
        #[error("the connection ended before {0}")]
        Ended(&'static str),

        /// Reading failed before the offer was whole: the connection broke, or
        /// the server kept it waiting past the reader's time.
        #[error("reading {0} failed: {1}")]
        Failed(&'static str, String),

        /// Writing the client's identification failed: the connection broke
        /// before the server heard it.
        #[error("telling it the client's identification failed: {0}")]
        Unsaid(String),

        /// A line before its first packet is longer than [`LONGEST_LINE`].
        #[error("it said a line longer than {LONGEST_LINE} bytes before its first packet")]
        LongLine,

        /// More than [`LINES_BEFORE`] lines came before its identification.
        #[error("it said more than {LINES_BEFORE} lines and no identification of SSH")]
        NoIdentification,

        /// Its identification names a protocol other than SSH 2.
        #[error("it identifies itself as no SSH 2 server: {0}")]
        Protocol(String),

        /// Its first packet's length is not one RFC 4253 section 6 frames: with
        /// its length field, 16 to 35,000 bytes, a multiple of eight.
        #[error(
            "its first packet says it is {0} bytes long, which RFC 4253 does not frame: with its \
             length field 16 to 35000 bytes, a multiple of 8"
        )]
        PacketLength(u32),

        /// Its first packet's padding is shorter than four bytes, or longer
        /// than the packet leaves room for.
        #[error("its first packet's padding of {0} bytes is not one RFC 4253 allows")]
        Padding(u8),

        /// Its first message is not `SSH_MSG_KEXINIT`.
        #[error("its first message is number {0}, not SSH_MSG_KEXINIT (20)")]
        NotKexinit(u8),

        /// Its `SSH_MSG_KEXINIT` does not read as RFC 4253 section 7.1 writes
        /// it.
        #[error("its SSH_MSG_KEXINIT does not read: {0}")]
        Kexinit(&'static str),
    }
}

/// What the server on `server` offers a client that identifies itself as
/// `identification`, its line end included (RFC 4253, section 4.2): the
/// line written and flushed, and the server's opening [`read`].
///
/// # Errors
///
/// [`Unheard::Unsaid`], where the identification cannot be written, and
/// otherwise as [`read`].
pub fn asked(server: impl Read + Write, identification: &[u8]) -> Result<Offer, Unheard> {
    let mut server = BufReader::new(server);
    let writer = server.get_mut();
    writer
        .write_all(identification)
        .and_then(|()| writer.flush())
        .map_err(|error| Unheard::Unsaid(atomos_error::said(&error)))?;
    read(&mut server)
}

/// What the server on `server` offers: its identification, read past any
/// lines it says first, and its first packet, which is to be its
/// `SSH_MSG_KEXINIT`. Reads nothing after that packet.
///
/// # Errors
///
/// [`Unheard`], where the connection ends first or what it says is not an
/// SSH 2 server's opening.
pub fn read(server: &mut impl BufRead) -> Result<Offer, Unheard> {
    let identification = identification(server)?;
    let (message, payload) = first_packet(server)?;
    if message != SSH_MSG_KEXINIT {
        return Err(Unheard::NotKexinit(message));
    }
    offered(identification, &payload)
}

/// The server's identification: the first line that starts `SSH-`, after
/// at most [`LINES_BEFORE`] others.
fn identification(server: &mut impl BufRead) -> Result<String, Unheard> {
    for _ in 0..=LINES_BEFORE {
        let line = line(server)?;
        if line.starts_with(b"SSH-") {
            let text = std::str::from_utf8(&line)
                .ok()
                .filter(|text| {
                    text.bytes()
                        .all(|byte| byte == b' ' || byte.is_ascii_graphic())
                })
                .ok_or_else(|| Unheard::Protocol(String::from_utf8_lossy(&line).into_owned()))?;
            return match protocol_of(text) {
                Some("2.0" | "1.99") => Ok(text.to_owned()),
                _ => Err(Unheard::Protocol(text.to_owned())),
            };
        }
    }
    Err(Unheard::NoIdentification)
}

/// The next line, without its line end -- a line feed, and a carriage
/// return before it where there is one: at most [`LONGEST_LINE`] bytes
/// with it.
fn line(server: &mut impl BufRead) -> Result<Vec<u8>, Unheard> {
    let mut line = Vec::new();
    let mut bounded = std::io::Read::take(&mut *server, LONGEST_LINE as u64);
    bounded
        .read_until(b'\n', &mut line)
        .map_err(unread("its identification"))?;
    match line.pop() {
        Some(b'\n') => {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            Ok(line)
        }
        Some(_) if line.len() + 1 == LONGEST_LINE => Err(Unheard::LongLine),
        _ => Err(Unheard::Ended("its identification")),
    }
}

/// Why `what` was not read, from the error reading it: the connection's
/// end, where it ended, and otherwise the error.
fn unread(what: &'static str) -> impl Fn(std::io::Error) -> Unheard {
    move |error| match error.kind() {
        std::io::ErrorKind::UnexpectedEof => Unheard::Ended(what),
        _ => Unheard::Failed(what, atomos_error::said(&error)),
    }
}

/// The protocol an identification names: what lies between `SSH-` and the
/// next `-`.
fn protocol_of(identification: &str) -> Option<&str> {
    identification
        .strip_prefix("SSH-")?
        .split_once('-')
        .map(|(protocol, _)| protocol)
}

/// The server's first binary packet, unencrypted and without a MAC, as
/// every packet before the first key is agreed is: its message's number,
/// and the rest of its payload. A server that sends `SSH_MSG_IGNORE` or
/// `SSH_MSG_DEBUG` before its `SSH_MSG_KEXINIT`, which RFC 4253 section 11
/// allows and OpenSSH never does, is not audited.
fn first_packet(server: &mut impl BufRead) -> Result<(u8, Vec<u8>), Unheard> {
    let mut length = [0_u8; 4];
    server
        .read_exact(&mut length)
        .map_err(unread("its first packet"))?;
    let length = u32::from_be_bytes(length);
    let framed = length.checked_add(4).filter(|total| {
        (SHORTEST_PACKET..=LONGEST_PACKET).contains(total) && total.is_multiple_of(BLOCK)
    });
    if framed.is_none() {
        return Err(Unheard::PacketLength(length));
    }
    // The padding's length and the message's number, then the rest.
    let mut head = [0_u8; 2];
    let mut rest = vec![0_u8; length as usize - head.len()];
    server
        .read_exact(&mut head)
        .and_then(|()| server.read_exact(&mut rest))
        .map_err(unread("its first packet"))?;
    let [padding, message] = head;
    match rest.len().checked_sub(usize::from(padding)) {
        Some(payload) if padding >= LEAST_PADDING => {
            rest.truncate(payload);
            Ok((message, rest))
        }
        _ => Err(Unheard::Padding(padding)),
    }
}

/// The offer an `SSH_MSG_KEXINIT`'s `payload` after its number makes, of
/// the server that identified itself so.
fn offered(identification: String, payload: &[u8]) -> Result<Offer, Unheard> {
    let mut reader = Reader::new(payload);
    reader
        .bytes(COOKIE)
        .map_err(|_| Unheard::Kexinit("its cookie is cut short"))?;
    let mut list = || {
        reader
            .name_list()
            .map(|names| names.into_iter().map(str::to_owned).collect::<Vec<_>>())
            .map_err(|_| {
                Unheard::Kexinit("a name-list is cut short or holds a name RFC 4251 does not allow")
            })
    };
    let key_exchange = list()?;
    let host_keys = list()?;
    let ciphers = [list()?, list()?];
    let macs = [list()?, list()?];
    let compression = [list()?, list()?];
    // The two lists of languages, read and not kept.
    list()?;
    list()?;
    reader
        .boolean()
        .map_err(|_| Unheard::Kexinit("it ends before first_kex_packet_follows"))?;
    reader
        .uint32()
        .map_err(|_| Unheard::Kexinit("it ends before its reserved field"))?;
    if !reader.is_done() {
        return Err(Unheard::Kexinit("bytes follow its reserved field"));
    }
    Ok(Offer {
        identification,
        key_exchange,
        host_keys,
        ciphers,
        macs,
        compression,
    })
}

#[cfg(test)]
mod tests {
    use std::io::BufReader;

    use atomos_cryptography::ssh::wire::{Bounded, Writer};
    use proptest::prelude::*;

    use super::{LINES_BEFORE, LONGEST_LINE, LONGEST_PACKET, Offer, Unheard, asked, read};

    /// OpenSSH 10.0's `SSH_MSG_KEXINIT` under the policy atomos's
    /// `sshd_config` held until 2026-12-28, as `ssh -vvv` showed it -- most
    /// lists of several names: its lists in their order.
    const OPENSSH: [&str; 10] = [
        "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,\
         ext-info-s,kex-strict-s-v00@openssh.com",
        "ssh-ed25519,ssh-ed25519-cert-v01@openssh.com",
        "aes256-gcm@openssh.com,aes128-gcm@openssh.com",
        "aes256-gcm@openssh.com,aes128-gcm@openssh.com",
        "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
        "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
        "none",
        "none",
        "",
        "",
    ];

    /// An `SSH_MSG_KEXINIT` of these ten lists.
    fn kexinit(lists: &[&str; 10]) -> Vec<u8> {
        let mut payload = vec![super::SSH_MSG_KEXINIT];
        payload.extend_from_slice(&[7; 16]);
        let mut writer = Writer::new(&mut payload);
        for list in lists {
            writer.string(Bounded::new("name-list", list.as_bytes()).expect("a short list"));
        }
        writer.byte(0).uint32(0);
        payload
    }

    /// `payload` in a binary packet, padded as RFC 4253 section 6 pads one
    /// before any cipher: to a multiple of eight, four bytes at least.
    fn packet(payload: &[u8]) -> Vec<u8> {
        let mut padding = 8 - (payload.len() + 5) % 8;
        if padding < 4 {
            padding += 8;
        }
        let mut packet = Vec::new();
        let length = u32::try_from(payload.len() + padding + 1).expect("a short packet");
        Writer::new(&mut packet)
            .uint32(length)
            .byte(u8::try_from(padding).expect("a byte"));
        packet.extend_from_slice(payload);
        packet.extend(std::iter::repeat_n(0, padding));
        packet
    }

    fn heard_of(bytes: &[u8]) -> Result<Offer, Unheard> {
        read(&mut BufReader::new(bytes))
    }

    fn opening(identification: &str, lists: &[&str; 10]) -> Vec<u8> {
        let mut bytes = format!("{identification}\r\n").into_bytes();
        bytes.extend(packet(&kexinit(lists)));
        bytes
    }

    fn names(list: &str) -> Vec<String> {
        list.split(',')
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// Verifies: REQ-TEST-847. Technique: partition. Oracle: specification.
    #[test]
    fn an_openssh_server_s_opening_is_read_list_by_list() {
        let offer = heard_of(&opening(
            "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4",
            &OPENSSH,
        ))
        .expect("an offer");
        assert_eq!(
            offer,
            Offer {
                identification: "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4".to_owned(),
                key_exchange: names(OPENSSH[0]),
                host_keys: names(OPENSSH[1]),
                ciphers: [names(OPENSSH[2]), names(OPENSSH[3])],
                macs: [names(OPENSSH[4]), names(OPENSSH[5])],
                compression: [names(OPENSSH[6]), names(OPENSSH[7])],
            }
        );
        assert_eq!(offer.protocol(), "2.0");
    }

    /// Verifies: REQ-TEST-847. Technique: partition. Oracle: specification.
    #[test]
    fn lines_before_the_identification_are_passed_over_and_a_line_feed_alone_ends_one() {
        let mut bytes = b"Welcome\r\nto the machine\n".to_vec();
        bytes.extend(b"SSH-1.99-Old_1.0\n");
        bytes.extend(packet(&kexinit(&OPENSSH)));
        let offer = heard_of(&bytes).expect("an offer");
        assert_eq!(offer.identification, "SSH-1.99-Old_1.0");
        assert_eq!(offer.protocol(), "1.99");
    }

    /// Verifies: REQ-TEST-847. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_server_of_another_protocol_or_one_that_never_identifies_itself_is_unheard() {
        assert_eq!(
            heard_of(&opening("SSH-1.5-Ancient", &OPENSSH)),
            Err(Unheard::Protocol("SSH-1.5-Ancient".to_owned()))
        );
        assert_eq!(
            heard_of(&opening("SSH-2.0", &OPENSSH)),
            Err(Unheard::Protocol("SSH-2.0".to_owned()))
        );
        assert_eq!(
            heard_of(b"SSH-2.0-caf\xc3\xa9\r\n"),
            Err(Unheard::Protocol("SSH-2.0-caf\u{e9}".to_owned()))
        );
        assert_eq!(
            heard_of(b"HTTP/1.1 400 Bad Request\r\n"),
            Err(Unheard::Ended("its identification"))
        );
        assert_eq!(heard_of(b""), Err(Unheard::Ended("its identification")));
        let chatter = "a line\r\n".repeat(LINES_BEFORE + 1);
        assert_eq!(heard_of(chatter.as_bytes()), Err(Unheard::NoIdentification));
        let longest = format!("{}\n", "a".repeat(LONGEST_LINE - 1));
        let mut bytes = longest.into_bytes();
        bytes.extend(opening("SSH-2.0-Fine", &OPENSSH));
        assert!(heard_of(&bytes).is_ok(), "a line of 255 bytes is read");
        let too_long = "a".repeat(LONGEST_LINE);
        assert_eq!(heard_of(too_long.as_bytes()), Err(Unheard::LongLine));
    }

    /// Verifies: REQ-TEST-847. Technique: boundary. Oracle: specification.
    #[test]
    fn a_first_packet_out_of_its_bounds_is_unheard() {
        let identified = |packet: &[u8]| {
            let mut bytes = b"SSH-2.0-X\r\n".to_vec();
            bytes.extend_from_slice(packet);
            heard_of(&bytes)
        };
        let framed = |length: u32, rest: &[u8]| {
            let mut packet = length.to_be_bytes().to_vec();
            packet.extend_from_slice(rest);
            packet
        };
        assert_eq!(identified(&[0, 0]), Err(Unheard::Ended("its first packet")));
        // 16 bytes with the length field, a multiple of eight, up to
        // 35,000.
        for unframed in [
            0,
            4,
            11,
            13,
            LONGEST_PACKET - 3,
            LONGEST_PACKET + 4,
            u32::MAX,
        ] {
            assert_eq!(
                identified(&framed(unframed, &[])),
                Err(Unheard::PacketLength(unframed)),
                "{unframed}"
            );
        }
        // The shortest packet and the longest are read whole: a message
        // that is no SSH_MSG_KEXINIT, said only once it was read.
        let mut shortest = vec![4, 2];
        shortest.extend([0; 10]);
        assert_eq!(
            identified(&framed(12, &shortest)),
            Err(Unheard::NotKexinit(2))
        );
        let mut longest = vec![4, 2];
        longest.resize(LONGEST_PACKET as usize - 4, 0);
        assert_eq!(
            identified(&framed(LONGEST_PACKET - 4, &longest)),
            Err(Unheard::NotKexinit(2))
        );
        assert_eq!(
            identified(&framed(12, &[4, 20])),
            Err(Unheard::Ended("its first packet"))
        );
        // Padding of three bytes, and padding longer than the packet.
        let mut short_padding = vec![3, 20];
        short_padding.extend([0; 10]);
        assert_eq!(
            identified(&framed(12, &short_padding)),
            Err(Unheard::Padding(3))
        );
        for padding in [11, 200] {
            let mut long_padding = vec![padding, 20];
            long_padding.extend([0; 10]);
            assert_eq!(
                identified(&framed(12, &long_padding)),
                Err(Unheard::Padding(padding))
            );
        }
        // Padding that leaves the message's number alone is read: a
        // KEXINIT with no cookie.
        let mut number_alone = vec![10, 20];
        number_alone.extend([0; 10]);
        assert_eq!(
            identified(&framed(12, &number_alone)),
            Err(Unheard::Kexinit("its cookie is cut short"))
        );
    }

    /// Verifies: REQ-TEST-847. Technique: syntax. Oracle: specification.
    #[test]
    fn a_first_message_that_is_no_whole_kexinit_is_unheard() {
        let identified = |payload: &[u8]| {
            let mut bytes = b"SSH-2.0-X\r\n".to_vec();
            bytes.extend(packet(payload));
            heard_of(&bytes)
        };
        assert_eq!(identified(&[2, 0, 0, 0, 0]), Err(Unheard::NotKexinit(2)));
        assert_eq!(
            identified(&[20, 1, 2]),
            Err(Unheard::Kexinit("its cookie is cut short"))
        );
        let whole = kexinit(&OPENSSH);
        let lists_end = whole.len() - 5;
        assert_eq!(
            identified(&whole[..lists_end - 1]),
            Err(Unheard::Kexinit(
                "a name-list is cut short or holds a name RFC 4251 does not allow"
            ))
        );
        assert_eq!(
            identified(&whole[..lists_end]),
            Err(Unheard::Kexinit("it ends before first_kex_packet_follows"))
        );
        assert_eq!(
            identified(&whole[..=lists_end]),
            Err(Unheard::Kexinit("it ends before its reserved field"))
        );
        let mut longer = whole.clone();
        longer.push(0);
        assert_eq!(
            identified(&longer),
            Err(Unheard::Kexinit("bytes follow its reserved field"))
        );
        let mut empty_name = OPENSSH;
        empty_name[1] = "ssh-ed25519,,ssh-rsa";
        assert!(matches!(
            identified(&kexinit(&empty_name)),
            Err(Unheard::Kexinit(_))
        ));
    }

    /// Verifies: REQ-TEST-847. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_read_that_fails_is_said_apart_from_the_end_of_the_connection() {
        /// A server whose every read fails as a wait that ran out.
        struct Waiting;
        impl std::io::Read for Waiting {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::WouldBlock.into())
            }
        }
        let unheard = read(&mut BufReader::new(Waiting)).expect_err("nothing was said");
        assert!(
            matches!(&unheard, Unheard::Failed("its identification", why) if !why.is_empty()),
            "{unheard:?}"
        );
        let mut identified = std::io::Read::chain(&b"SSH-2.0-X\r\n"[..], Waiting);
        let unheard = read(&mut BufReader::new(&mut identified)).expect_err("no packet");
        assert!(
            matches!(&unheard, Unheard::Failed("its first packet", _)),
            "{unheard:?}"
        );
    }

    /// A server that says `opening`, keeps what the client writes, and
    /// refuses every write where it `refuses`.
    struct Scripted {
        opening: std::io::Cursor<Vec<u8>>,
        written: Vec<u8>,
        refuses: bool,
    }

    impl std::io::Read for Scripted {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            std::io::Read::read(&mut self.opening, buffer)
        }
    }

    impl std::io::Write for Scripted {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.refuses {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.written.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Verifies: REQ-TEST-847. Technique: scenario. Oracle: specification.
    #[test]
    fn a_client_says_its_identification_and_then_hears_the_server_s_opening() {
        let mut server = Scripted {
            opening: std::io::Cursor::new(opening("SSH-2.0-Fine", &OPENSSH)),
            written: Vec::new(),
            refuses: false,
        };
        let offer = asked(&mut server, b"SSH-2.0-client\r\n").expect("an offer");
        assert_eq!(server.written, b"SSH-2.0-client\r\n");
        assert_eq!(
            offer,
            heard_of(&opening("SSH-2.0-Fine", &OPENSSH)).expect("an offer")
        );
    }

    /// Verifies: REQ-TEST-847. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_client_that_cannot_say_its_identification_hears_nothing() {
        let mut server = Scripted {
            opening: std::io::Cursor::new(opening("SSH-2.0-Fine", &OPENSSH)),
            written: Vec::new(),
            refuses: true,
        };
        let unheard = asked(&mut server, b"SSH-2.0-client\r\n").expect_err("nothing was said");
        assert!(
            matches!(&unheard, Unheard::Unsaid(why) if !why.is_empty()),
            "{unheard:?}"
        );
        assert_eq!(server.opening.position(), 0, "nothing was read");
    }

    /// Verifies: REQ-TEST-847. Technique: partition. Oracle: specification.
    #[test]
    fn each_refusal_says_what_was_not_heard() {
        for (unheard, said) in [
            (
                Unheard::Ended("its first packet"),
                "the connection ended before its first packet",
            ),
            (
                Unheard::Failed("its first packet", "timed out".to_owned()),
                "reading its first packet failed: timed out",
            ),
            (
                Unheard::Unsaid("broken pipe".to_owned()),
                "telling it the client's identification failed: broken pipe",
            ),
            (
                Unheard::LongLine,
                "it said a line longer than 255 bytes before its first packet",
            ),
            (
                Unheard::NoIdentification,
                "it said more than 1024 lines and no identification of SSH",
            ),
            (
                Unheard::Protocol("SSH-1.5-X".to_owned()),
                "it identifies itself as no SSH 2 server: SSH-1.5-X",
            ),
            (
                Unheard::PacketLength(9),
                "its first packet says it is 9 bytes long, which RFC 4253 does not frame: with \
                 its length field 16 to 35000 bytes, a multiple of 8",
            ),
            (
                Unheard::Padding(2),
                "its first packet's padding of 2 bytes is not one RFC 4253 allows",
            ),
            (
                Unheard::NotKexinit(5),
                "its first message is number 5, not SSH_MSG_KEXINIT (20)",
            ),
            (
                Unheard::Kexinit("its cookie is cut short"),
                "its SSH_MSG_KEXINIT does not read: its cookie is cut short",
            ),
        ] {
            assert_eq!(unheard.to_string(), said);
        }
    }

    /// A bound of RFC 4253 a generated opening breaks, or none.
    #[derive(Debug, Clone)]
    enum Breach {
        None,
        LongLine,
        Protocol(&'static str),
        Length(u32),
        Padding(u8),
        Message(u8),
        CutShort(usize),
    }

    /// Every [`Breach`], each bound by values on either side of it.
    fn breaches() -> impl Strategy<Value = Breach> {
        prop_oneof![
            Just(Breach::None),
            Just(Breach::LongLine),
            proptest::sample::select(vec!["1.5", "2.1", "3.0"]).prop_map(Breach::Protocol),
            any::<u32>()
                .prop_filter("a length RFC 4253 does not frame", |length| {
                    !length.checked_add(4).is_some_and(|total| {
                        (16..=LONGEST_PACKET).contains(&total) && total.is_multiple_of(8)
                    })
                })
                .prop_map(Breach::Length),
            (0..super::LEAST_PADDING).prop_map(Breach::Padding),
            any::<u8>()
                .prop_filter("another message", |message| *message
                    != super::SSH_MSG_KEXINIT)
                .prop_map(Breach::Message),
            any::<usize>().prop_map(Breach::CutShort),
        ]
    }

    /// The bytes of an opening with the lines `before` it, broken as
    /// `breach` says and followed by `after`, and what it is to be heard
    /// as: derived from the RFC's bounds, never from the reader.
    fn breaching(
        before: &[String],
        breach: &Breach,
        after: &[u8],
    ) -> (Vec<u8>, Result<Offer, Unheard>) {
        let mut bytes: Vec<u8> = before
            .iter()
            .flat_map(|line| format!("{line}\r\n").into_bytes())
            .collect();
        let identification = match breach {
            Breach::LongLine => format!("SSH-2.0-{}", "a".repeat(LONGEST_LINE)),
            Breach::Protocol(protocol) => format!("SSH-{protocol}-Other"),
            _ => "SSH-2.0-Generated".to_owned(),
        };
        bytes.extend(format!("{identification}\r\n").into_bytes());
        let mut payload = kexinit(&OPENSSH);
        if let Breach::Message(message) = breach {
            payload[0] = *message;
        }
        let mut framed = packet(&payload);
        match breach {
            Breach::Length(length) => framed[..4].copy_from_slice(&length.to_be_bytes()),
            Breach::Padding(padding) => framed[4] = *padding,
            Breach::CutShort(at) => framed.truncate(at % framed.len()),
            _ => {}
        }
        bytes.extend(framed);
        if !matches!(breach, Breach::CutShort(_)) {
            bytes.extend(after);
        }
        let expected = match breach {
            Breach::None => Ok(Offer {
                identification,
                key_exchange: names(OPENSSH[0]),
                host_keys: names(OPENSSH[1]),
                ciphers: [names(OPENSSH[2]), names(OPENSSH[3])],
                macs: [names(OPENSSH[4]), names(OPENSSH[5])],
                compression: [names(OPENSSH[6]), names(OPENSSH[7])],
            }),
            Breach::LongLine => Err(Unheard::LongLine),
            Breach::Protocol(_) => Err(Unheard::Protocol(identification)),
            Breach::Length(length) => Err(Unheard::PacketLength(*length)),
            Breach::Padding(padding) => Err(Unheard::Padding(*padding)),
            Breach::Message(message) => Err(Unheard::NotKexinit(*message)),
            Breach::CutShort(_) => Err(Unheard::Ended("its first packet")),
        };
        (bytes, expected)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TEST-847. Technique: property. Oracle: relation.
        #[test]
        fn any_lists_of_lawful_names_are_heard_as_they_were_offered(
            lists in proptest::array::uniform10(
                proptest::collection::vec("[a-z0-9@.\\-]{1,40}", 0..6)
            ),
        ) {
            let joined: Vec<String> = lists.iter().map(|names| names.join(",")).collect();
            let written: [&str; 10] = std::array::from_fn(|index| joined[index].as_str());
            let offer = heard_of(&opening("SSH-2.0-Any", &written));
            prop_assert_eq!(
                offer,
                Ok(Offer {
                    identification: "SSH-2.0-Any".to_owned(),
                    key_exchange: lists[0].clone(),
                    host_keys: lists[1].clone(),
                    ciphers: [lists[2].clone(), lists[3].clone()],
                    macs: [lists[4].clone(), lists[5].clone()],
                    compression: [lists[6].clone(), lists[7].clone()],
                })
            );
        }

        /// Verifies: REQ-TEST-847. Technique: property. Oracle: invariant.
        #[test]
        fn any_message_in_a_framed_packet_is_read_as_a_kexinit_or_refused_as_none(
            message in any::<u8>(),
            body in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let mut payload = vec![message];
            payload.extend(&body);
            let mut bytes = b"SSH-2.0-X\r\n".to_vec();
            bytes.extend(packet(&payload));
            match heard_of(&bytes) {
                Ok(_) => prop_assert_eq!(message, super::SSH_MSG_KEXINIT),
                Err(Unheard::NotKexinit(number)) => prop_assert_eq!(number, message),
                Err(Unheard::Kexinit(_)) => prop_assert_eq!(message, super::SSH_MSG_KEXINIT),
                Err(other) => {
                    return Err(TestCaseError::fail(format!("a framed packet refused as {other:?}")));
                }
            }
        }

        /// Verifies: REQ-TEST-847. Technique: property, boundary. Oracle: specification.
        /// An opening made as RFC 4253 makes one -- lines before it, an
        /// identification, a framed `SSH_MSG_KEXINIT`, bytes after it -- with
        /// at most one of its bounds broken: heard whole, or refused as the
        /// bound it breaks, and nothing after its packet read.
        #[test]
        fn an_opening_is_heard_or_refused_as_the_bound_it_breaks_and_nothing_after_it_is_read(
            before in proptest::collection::vec("[a-zA-Z0-9 ]{0,80}", 0..4),
            breach in breaches(),
            after in proptest::collection::vec(any::<u8>(), 0..32),
        ) {
            let (bytes, expected) = breaching(&before, &breach, &after);
            let mut reader = BufReader::new(&bytes[..]);
            let heard = read(&mut reader);
            prop_assert_eq!(&heard, &expected);
            if matches!(heard, Ok(_) | Err(Unheard::NotKexinit(_))) {
                let mut rest = Vec::new();
                std::io::Read::read_to_end(&mut reader, &mut rest).expect("the bytes after it");
                prop_assert_eq!(rest, after);
            }
        }
    }
}
