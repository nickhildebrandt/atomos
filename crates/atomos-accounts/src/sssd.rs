// SPDX-License-Identifier: MIT OR Apache-2.0

//! The account databases as SSSD answers them: the requests and replies of
//! its NSS responder, the protocol `libnss_sss.so` and `libsubid_sss.so`
//! speak over the responder's socket (SSSD 2.10.2's `sss_client/common.c`,
//! `sss_cli.h`, `sss_client/subid/sss_subid.c` and the responder's
//! `nss_protocol_pwent.c` and `nss_protocol_subid.c`).
//!
//! SSSD serves the accounts of a directory -- LDAP, Active Directory,
//! FreeIPA -- that no line of `/etc/passwd` names, and FreeIPA's ranges of
//! subordinate ids, which `newuidmap` asks through `libsubid_sss.so` where
//! `/etc/nsswitch.conf` names `subid: sss` ([`crate::subid`]). Its clients
//! and its responder agree on the protocol's version before every
//! conversation (`SSS_NSS_PROTOCOL_VERSION`, 1); atomos asks the two
//! questions the subordinate ids need, a user's name by their user id and
//! their ranges by their name.
//!
//! A request and a reply are a packet: a header of four 32-bit numbers in
//! the machine's own byte order -- the packet's whole length, the command,
//! the reply's status (an `errno`, 0 for an answer; reserved in a
//! request), one reserved -- and a body the command defines. A conversation
//! opens with the version asked and agreed ([`Command::Version`]).
//!
//! As the rest of the crate, this reads and writes bytes and nothing else:
//! the caller holds the socket.
//!
//! The protocol is SSSD's own, not a published interface (the coordinator
//! chose it over `libsubid_<name>.so` and `getsubids`, 2026-12-28): a
//! reply in another form than version [`VERSION`] gives it is refused by
//! name, never read as no answer ([`Error::Form`]). Every reply but one is
//! held to a recording of Debian 13's own SSSD (`sssd-common`
//! 2.10.1-2+deb13u1; CONTRIBUTING §7 rule 18, roadmap M15.115), kept in
//! `data/sssd/debian-13.tsv` and made by
//! `crates/atomos-cli/tests/qemu/sssd.rs`: the version, an entry and none,
//! and no ranges, of a user without any and of a user unknown -- each an
//! empty reply of status 0, as SSSD's sources say. The one left, a range
//! served from a FreeIPA domain, which only a machine of such a domain
//! answers, stays open under M15.115 until 2027-01-31.

use std::time::Duration;

/// The NSS responder's socket, at the place SSSD's build puts its pipes by
/// default (`PIPE_PATH`, `/var/lib/sss/pipes`) and Debian, Ubuntu, Fedora,
/// Arch and openSUSE build it with.
pub const SOCKET: &str = "/var/lib/sss/pipes/nss";

/// How long SSSD's own client waits for the responder, each send and each
/// receive (`SSS_CLI_SOCKET_TIMEOUT`, 300 seconds): the patience
/// `newuidmap` itself has through `libsubid_sss.so`, so that atomos gives
/// up on no answer the program it asks for would have had.
pub const PATIENCE: Duration = Duration::from_secs(300);

/// The NSS responder's protocol version (`SSS_NSS_PROTOCOL_VERSION`).
pub const VERSION: u32 = 1;

/// A header's length: four 32-bit numbers (`SSS_NSS_HEADER_SIZE`).
pub const HEADER: usize = 16;

/// The longest body read: a user's entry and their ranges come to a few
/// hundred bytes, and a reply that claims more than this is refused
/// before anything is read for it, so that a responder cannot make the
/// reader take memory it names.
pub const LONGEST_BODY: usize = 64 * 1024;

/// The longest name the client hands the responder, its terminating NUL
/// not counted: shorter than `SSS_NAME_MAX`, Linux's `LOGIN_NAME_MAX`
/// (256), as `sss_strnlen` holds it.
const LONGEST_NAME: usize = 255;

/// A command of SSSD's client protocol (`enum sss_cli_command`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// `SSS_GET_VERSION`: the client's version, agreed by the responder's.
    Version = 0x0001,
    /// `SSS_NSS_GETPWUID`: a user's entry by their user id.
    PasswdByUid = 0x0012,
    /// `SSS_NSS_GET_SUBID_RANGES`: a user's ranges of subordinate user and
    /// group ids, by their name.
    SubidRanges = 0x0130,
}

atomos_error::error! {
    /// What makes a request one SSSD cannot be asked, or a reply none.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A name SSSD's client would not send.
        Name(String),
        /// The responder answered with an error: errno(3)'s number, which the
        /// caller names as its system names it.
        Status(u32),
        /// The reply is to another command than the one asked.
        Command {
            /// What was asked.
            asked: u32,
            /// What the reply says it answers.
            answered: u32,
        },
        /// The reply claims a body longer than [`LONGEST_BODY`].
        TooLong(u32),
        /// The body is not the form version [`VERSION`] gives the command's
        /// reply: shorter, longer, or other than it says. Refused by name,
        /// never read as no answer.
        Form {
            /// The command it answers.
            command: Command,
            /// What is wrong with it.
            why: &'static str,
        },
        /// The responder speaks another version.
        Version(u32),
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Name(text) => write!(
                formatter,
                "the name {text:?} is none SSSD's client sends: it holds a NUL byte or is longer than \
         {LONGEST_NAME} bytes"
            ),
            Self::Status(..) => {
                formatter.write_str("SSSD's responder answered with an error, no answer")
            }
            Self::Command { asked, answered } => write!(
                formatter,
                "SSSD's responder answered the command {answered:#06x}, and {asked:#06x} was asked"
            ),
            Self::TooLong(number) => write!(
                formatter,
                "SSSD's responder announced a reply of {number} bytes, more than any answer asked for"
            ),
            Self::Form { command, why } => write!(
                formatter,
                "SSSD answered {command:?} in a form this atomos does not know: {why}"
            ),
            Self::Version(number) => write!(
                formatter,
                "SSSD's responder speaks version {number} of its protocol, and atomos version {VERSION}"
            ),
        }
    }
}

/// A request: the header, then the body.
#[must_use]
pub fn request(command: Command, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(HEADER + body.len()).unwrap_or(u32::MAX);
    let mut packet = Vec::with_capacity(HEADER + body.len());
    for word in [length, command as u32, 0, 0] {
        packet.extend_from_slice(&word.to_ne_bytes());
    }
    packet.extend_from_slice(body);
    packet
}

/// The version asked for, which opens every conversation
/// (`sss_cli_check_version`).
#[must_use]
pub fn version() -> Vec<u8> {
    request(Command::Version, &VERSION.to_ne_bytes())
}

/// A user's entry asked by their user id.
#[must_use]
pub fn passwd_by_uid(uid: u32) -> Vec<u8> {
    request(Command::PasswdByUid, &uid.to_ne_bytes())
}

/// A user's ranges asked by their name, written with its terminating NUL
/// as `shadow_subid_list_owner_ranges` writes it.
///
/// # Errors
///
/// [`Error::Name`] for a name that holds a NUL byte or is longer than
/// SSSD's client sends.
pub fn subid_ranges(name: &str) -> Result<Vec<u8>, Error> {
    if name.contains('\0') || name.len() > LONGEST_NAME {
        return Err(Error::Name(name.to_owned()));
    }
    let mut body = Vec::with_capacity(name.len() + 1);
    body.extend_from_slice(name.as_bytes());
    body.push(0);
    Ok(request(Command::SubidRanges, &body))
}

/// The length of the body that follows a reply's `header` to `asked`, as
/// `sss_cli_recv_rep` reads it: none where the length the header gives is
/// no longer than the header.
///
/// # Errors
///
/// [`Error::Status`] where the responder answered with an error,
/// [`Error::Command`] where it answered another command, and
/// [`Error::TooLong`] where it announces more than [`LONGEST_BODY`].
pub fn body_length(header: [u8; HEADER], asked: Command) -> Result<usize, Error> {
    let [length, command, status, _] = words(&header);
    if status != 0 {
        return Err(Error::Status(status));
    }
    if command != asked as u32 {
        return Err(Error::Command {
            asked: asked as u32,
            answered: command,
        });
    }
    let body = usize::try_from(length)
        .unwrap_or(usize::MAX)
        .saturating_sub(HEADER);
    if body > LONGEST_BODY {
        return Err(Error::TooLong(length));
    }
    Ok(body)
}

/// The responder's version, agreed where it is [`VERSION`].
///
/// # Errors
///
/// [`Error::Form`] for a body too short for it, [`Error::Version`] for
/// another version.
pub fn agreed(body: &[u8]) -> Result<(), Error> {
    let version = word(body, 0)
        .filter(|_| body.len() == 4)
        .ok_or(Error::Form {
            command: Command::Version,
            why: "it is no one version",
        })?;
    if version == VERSION {
        Ok(())
    } else {
        Err(Error::Version(version))
    }
}

/// The name in a reply to [`Command::PasswdByUid`]: none where SSSD knows
/// no such user, which it says with no entry (`sss_cmd_empty_packet`).
/// The body is the number of entries, a reserved word, and each entry's
/// user id, group id, and name, password, GECOS, home and shell, each
/// ended by a NUL.
///
/// # Errors
///
/// [`Error::Form`] where it is no such reply -- shorter or longer than an
/// empty one or one entry, or of more entries -- or the name is no UTF-8.
pub fn name(body: &[u8]) -> Result<Option<String>, Error> {
    let refused = |why| Error::Form {
        command: Command::PasswdByUid,
        why,
    };
    let count = word(body, 0).ok_or(refused("it is shorter than its count of entries"))?;
    match count {
        0 if body.len() == 8 => return Ok(None),
        0 => return Err(refused("it numbers no entry and holds more")),
        1 => {}
        _ => return Err(refused("it numbers more than the one entry asked for")),
    }
    let strings = body
        .get(16..)
        .ok_or(refused("it is shorter than an entry's ids"))?;
    // Five strings, each ended: the last byte a NUL, and six pieces between
    // the NULs, the last of them empty.
    if strings.last() != Some(&0) || strings.split(|byte| *byte == 0).count() != 6 {
        return Err(refused(
            "its entry is no name, password, GECOS, home and shell, each ended",
        ));
    }
    let end = strings
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or_default();
    let name = std::str::from_utf8(&strings[..end]).map_err(|_| refused("its name is no UTF-8"))?;
    if name.is_empty() {
        return Err(refused("its name is empty"));
    }
    Ok(Some(name.to_owned()))
}

/// A range of subordinate ids SSSD gives: `count` ids from `first`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    /// The first id.
    pub first: u32,
    /// How many.
    pub count: u32,
}

/// A user's ranges as SSSD gives them: of user ids and of group ids.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ranges {
    /// Of user ids.
    pub uid: Vec<Range>,
    /// Of group ids.
    pub gid: Vec<Range>,
}

/// The ranges in a reply to [`Command::SubidRanges`], read as
/// `shadow_subid_list_owner_ranges` reads them: the number of user ids'
/// ranges, the number of group ids', then each range as its first id and
/// its count, the user ids' first. A user SSSD knows nothing of, or who has
/// no range, is a reply with none.
///
/// # Errors
///
/// [`Error::Form`] where the body is shorter than its two numbers, not a
/// whole number of pairs of words, or shorter or longer than the ranges it
/// numbers.
pub fn ranges(body: &[u8]) -> Result<Ranges, Error> {
    let refused = |why| Error::Form {
        command: Command::SubidRanges,
        why,
    };
    if body.len() < 8 || body.len() % 8 != 0 {
        return Err(refused("it is no whole number of pairs of 32-bit words"));
    }
    let [uids, gids] = [0, 4]
        .map(|at| word(body, at).map_or(0, |count| usize::try_from(count).unwrap_or(usize::MAX)));
    let pairs = body.len() / 8 - 1;
    if uids > pairs || gids > pairs - uids {
        return Err(refused("it numbers more ranges than it holds"));
    }
    if uids + gids < pairs {
        return Err(refused("it holds more ranges than it numbers"));
    }
    let range = |index: usize| Range {
        first: word(body, 8 + 8 * index).unwrap_or_default(),
        count: word(body, 12 + 8 * index).unwrap_or_default(),
    };
    Ok(Ranges {
        uid: (0..uids).map(range).collect(),
        gid: (uids..uids + gids).map(range).collect(),
    })
}

/// The 32-bit word at `at`, in the machine's byte order; none past the
/// end.
fn word(bytes: &[u8], at: usize) -> Option<u32> {
    let word = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_ne_bytes(word.try_into().ok()?))
}

/// A header's four words.
fn words(header: &[u8; HEADER]) -> [u32; 4] {
    [0, 4, 8, 12].map(|at| word(header, at).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::{
        Command, Error, HEADER, LONGEST_BODY, LONGEST_NAME, Range, Ranges, VERSION, agreed,
        body_length, name, passwd_by_uid, ranges, request, subid_ranges, version,
    };

    /// The words, in the machine's byte order, as SSSD's
    /// `SAFEALIGN_COPY_UINT32` writes them.
    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_ne_bytes()).collect()
    }

    fn header(length: u32, command: u32, status: u32) -> [u8; HEADER] {
        words(&[length, command, status, 0])
            .try_into()
            .expect("sixteen bytes")
    }

    /// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: partition. Oracle: specification.
    ///
    /// Atomos asks SSSD as `libsubid_sss.so` asks it
    /// (M15.115). Inputs: each request written and compared word by
    /// word. Against SSSD 2.10.2's `sss_cli_send_req` (the header: length,
    /// command, two reserved words), `sss_cli_check_version` and
    /// `shadow_subid_list_owner_ranges` (the name and its NUL).
    #[test]
    fn a_request_is_the_header_then_the_command_s_body() {
        assert_eq!(version(), words(&[20, 0x0001, 0, 0, 1]));
        assert_eq!(
            passwd_by_uid(1_234_567),
            words(&[20, 0x0012, 0, 0, 1_234_567])
        );
        let mut ranges = words(&[20, 0x0130, 0, 0]);
        ranges.extend_from_slice(b"ada\0");
        assert_eq!(subid_ranges("ada"), Ok(ranges));
        assert_eq!(request(Command::Version, &[]).len(), HEADER);
        for refused in ["a\0b".to_owned(), "a".repeat(256)] {
            assert!(
                matches!(subid_ranges(&refused), Err(Error::Name(_))),
                "{refused:?}"
            );
        }
        assert!(subid_ranges(&"a".repeat(255)).is_ok());
    }

    /// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: partition. Oracle: specification.
    ///
    /// A reply is read as SSSD's client reads it (M15.115).
    /// Partitioned over `sss_cli_recv_rep`'s checks -- an answer,
    /// an error, another command, no body, too long a body. Against SSSD
    /// 2.10.2's `sss_client/common.c`.
    #[test]
    fn a_reply_s_header_is_held_to_the_command_asked_and_its_status() {
        assert_eq!(
            body_length(header(24, 0x0130, 0), Command::SubidRanges),
            Ok(8)
        );
        assert_eq!(body_length(header(16, 0x0001, 0), Command::Version), Ok(0));
        assert_eq!(body_length(header(3, 0x0001, 0), Command::Version), Ok(0));
        assert_eq!(
            body_length(header(24, 0x0130, 2), Command::SubidRanges),
            Err(Error::Status(2))
        );
        let other = body_length(header(24, 0x0012, 0), Command::SubidRanges);
        assert_eq!(
            other,
            Err(Error::Command {
                asked: 0x0130,
                answered: 0x0012
            })
        );
        assert!(
            other
                .expect_err("refused")
                .to_string()
                .contains("command 0x0012, and 0x0130")
        );
        let longest = u32::try_from(LONGEST_BODY + HEADER).expect("small");
        assert_eq!(
            body_length(header(longest, 0x0012, 0), Command::PasswdByUid),
            Ok(LONGEST_BODY)
        );
        assert_eq!(
            body_length(header(longest + 1, 0x0012, 0), Command::PasswdByUid),
            Err(Error::TooLong(longest + 1))
        );
    }

    /// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: partition. Oracle: specification.
    #[test]
    fn the_version_is_agreed_where_it_is_one() {
        assert_eq!(agreed(&words(&[1])), Ok(()));
        assert_eq!(agreed(&words(&[2])), Err(Error::Version(2)));
        for other in [vec![1, 0], words(&[1, 0]), Vec::new()] {
            let refused = agreed(&other).expect_err("no one version");
            assert!(matches!(refused, Error::Form { .. }), "{other:?}");
            assert!(
                refused
                    .to_string()
                    .contains("SSSD answered Version in a form this atomos does not know")
            );
        }
    }

    /// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: partition. Oracle: specification.
    ///
    /// A directory user's name is the one SSSD gives
    /// (M15.115). Inputs: a reply as the responder writes it, none, and
    /// broken ones. Against SSSD 2.10.2's `nss_protocol_fill_pwent` and
    /// `sss_cmd_empty_packet`.
    #[test]
    fn a_name_is_the_first_string_of_the_entry_and_none_where_there_is_no_entry() {
        let mut entry = words(&[1, 0, 1_234_567, 1_234_567]);
        entry.extend_from_slice(b"ada@example.org\0*\0Ada\0/home/ada\0/bin/bash\0");
        assert_eq!(name(&entry), Ok(Some("ada@example.org".to_owned())));
        assert_eq!(name(&words(&[0, 0])), Ok(None));
        for broken in [
            words(&[]),
            words(&[1, 0, 5]),
            [words(&[1, 0, 5, 5]), b"ada".to_vec()].concat(),
            [words(&[1, 0, 5, 5]), b"\0".to_vec()].concat(),
            [words(&[1, 0, 5, 5]), b"\xff\0\0\0\0\0".to_vec()].concat(),
            [words(&[1, 0, 5, 5]), b"ada\0*\0\0/\0".to_vec()].concat(),
            [words(&[1, 0, 5, 5]), b"\0*\0\0/\0/bin/sh\0".to_vec()].concat(),
            [words(&[1, 0, 5, 5]), b"ada\0*\0\0/\0/bin/sh\0x".to_vec()].concat(),
            [words(&[1, 0, 5, 5]), b"ada\0*\0\0/\0/bin/sh\0x\0".to_vec()].concat(),
            words(&[0, 0, 0]),
            [words(&[2, 0, 5, 5]), b"ada\0*\0\0/\0/bin/sh\0".to_vec()].concat(),
        ] {
            assert!(
                matches!(
                    name(&broken),
                    Err(Error::Form {
                        command: Command::PasswdByUid,
                        ..
                    })
                ),
                "{broken:?}"
            );
        }
    }

    /// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: partition. Oracle: specification.
    ///
    /// A directory user's ranges are the ones SSSD gives
    /// (M15.115). Inputs: FreeIPA's one range of each kind, several,
    /// none, and each of the client's refusals. Against SSSD 2.10.2's
    /// `nss_protocol_fill_subid_ranges` and `shadow_subid_list_owner_ranges`.
    #[test]
    fn ranges_are_the_user_ids_then_the_group_ids_as_numbered() {
        let freeipa = words(&[1, 1, 2_147_483_648, 65_536, 2_147_483_648, 65_536]);
        let one = Range {
            first: 2_147_483_648,
            count: 65_536,
        };
        assert_eq!(
            ranges(&freeipa),
            Ok(Ranges {
                uid: vec![one],
                gid: vec![one]
            })
        );
        let two = words(&[2, 1, 100_000, 10, 200_000, 20, 300_000, 30]);
        let read = ranges(&two).expect("read");
        assert_eq!(read.uid.len(), 2);
        assert_eq!(read.uid[1].first, 200_000);
        assert_eq!(
            read.gid,
            [Range {
                first: 300_000,
                count: 30
            }]
        );
        assert_eq!(ranges(&words(&[0, 0])), Ok(Ranges::default()));
        for broken in [
            words(&[]),
            words(&[1]),
            words(&[1, 1, 5]),
            words(&[1, 1, 5, 5]),
            words(&[0, 2, 5, 5]),
            words(&[u32::MAX, 0]),
            words(&[0, 0, 5, 5]),
            words(&[1, 0, 5, 5, 6, 6]),
        ] {
            assert!(
                matches!(
                    ranges(&broken),
                    Err(Error::Form {
                        command: Command::SubidRanges,
                        ..
                    })
                ),
                "{broken:?}"
            );
        }
    }

    /// The recording of Debian 13's own SSSD (`sssd-common`
    /// 2.10.1-2+deb13u1), made by `crates/atomos-cli/tests/qemu/sssd.rs`.
    const RECORDED: &str = include_str!("../data/sssd/debian-13.tsv");

    /// The bytes a recording's hexadecimal text writes.
    fn bytes(hexadecimal: &str) -> Vec<u8> {
        (0..hexadecimal.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hexadecimal[at..at + 2], 16).expect("hexadecimal"))
            .collect()
    }

    /// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: partition. Oracle:
    /// reference (Debian 13's SSSD, recorded).
    ///
    /// atomos asks Debian's own SSSD as its client does, and reads what it
    /// answered as it meant it (CONTRIBUTING §7 rule 18, roadmap M15.115).
    /// Partitioned over the questions the recording asked: the version; a
    /// user's entry, of a user the domain knows and of one it does not; the
    /// ranges of a user without any and of one it does not know. Each
    /// request the recorder wrote from SSSD's own client is atomos's byte
    /// for byte; each reply's header is held to its command and body, and
    /// the body read as the responder meant it -- an empty reply, status 0,
    /// where there is no entry and no range.
    #[test]
    fn debian_s_sssd_is_asked_and_read_as_it_answered() {
        let mut asked = None;
        let mut read = Vec::new();
        for line in RECORDED.lines().filter(|line| !line.starts_with('#')) {
            let mut fields = line.split('\t');
            let mut field = || fields.next().expect("a question, a way and a packet");
            let (question, way, packet) = (field(), field(), bytes(field()));
            let header: [u8; HEADER] = packet[..HEADER].try_into().expect("a header");
            let command = [Command::Version, Command::PasswdByUid, Command::SubidRanges]
                .into_iter()
                .find(|command| super::words(&header)[1] == *command as u32)
                .expect("a command asked");
            if way == "sent" {
                let argument = question
                    .split_once(':')
                    .map_or("", |(_, argument)| argument);
                let ours = match command {
                    Command::Version => version(),
                    Command::PasswdByUid => passwd_by_uid(argument.parse().expect("an id")),
                    Command::SubidRanges => subid_ranges(argument).expect("a request"),
                };
                assert_eq!(packet, ours, "{line}");
                asked = Some(command);
                continue;
            }
            assert_eq!(asked, Some(command), "{line}");
            let body = &packet[HEADER..];
            assert_eq!(body_length(header, command), Ok(body.len()), "{line}");
            read.push(match command {
                Command::Version => format!("{question} {:?}", agreed(body)),
                Command::PasswdByUid => format!("{question} {:?}", name(body)),
                Command::SubidRanges => format!("{question} {:?}", ranges(body)),
            });
        }
        assert_eq!(
            read,
            [
                "version Ok(())",
                "passwd:1500 Ok(())",
                "passwd:1500 Ok(Some(\"ada\"))",
                "passwd:4242 Ok(())",
                "passwd:4242 Ok(None)",
                "subid:ada Ok(())",
                "subid:ada Ok(Ranges { uid: [], gid: [] })",
                "subid:nobody-here Ok(())",
                "subid:nobody-here Ok(Ranges { uid: [], gid: [] })",
            ]
        );
    }

    mod properties {
        use proptest::prelude::*;

        use super::super::{Range, Ranges, ranges};

        fn some() -> impl Strategy<Value = Vec<Range>> {
            prop::collection::vec(
                (any::<u32>(), any::<u32>()).prop_map(|(first, count)| Range { first, count }),
                0..8,
            )
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Verifies: REQ-BUILD-737, REQ-BUILD-736. Technique: property. Oracle: specification.
            ///
            /// Any ranges written as SSSD's responder writes them -- the two
            /// counts, then each range's first id and count, the user ids'
            /// first -- read back to themselves; with any pair after them,
            /// they are refused as a form this atomos does not know.
            #[test]
            fn ranges_written_as_the_responder_writes_them_read_back(
                uid in some(),
                gid in some(),
                after in 0..3_usize,
            ) {
                let mut body = Vec::new();
                for count in [uid.len(), gid.len()] {
                    body.extend_from_slice(&u32::try_from(count).expect("few").to_ne_bytes());
                }
                for range in uid.iter().chain(&gid) {
                    body.extend_from_slice(&range.first.to_ne_bytes());
                    body.extend_from_slice(&range.count.to_ne_bytes());
                }
                prop_assert_eq!(ranges(&body), Ok(Ranges { uid, gid }));
                body.extend(std::iter::repeat_n(7, after * 8));
                prop_assert_eq!(ranges(&body).is_err(), after > 0);
            }
        }
    }

    /// Verifies: REQ-BUILD-737. Technique: partition (a name the client
    /// cannot send, an error's status, a reply longer than any answer,
    /// another version).
    /// Oracle: specification -- each refusal says what was wrong, with the
    /// bound it broke.
    #[test]
    fn a_refusal_of_the_protocol_says_the_bound_it_broke() {
        assert_eq!(
            Error::Name("ada\0".to_owned()).to_string(),
            format!(
                "the name \"ada\\0\" is none SSSD's client sends: it holds a NUL byte or is \
                 longer than {LONGEST_NAME} bytes"
            )
        );
        assert_eq!(
            Error::Status(5).to_string(),
            "SSSD's responder answered with an error, no answer"
        );
        assert_eq!(
            Error::TooLong(70_000).to_string(),
            "SSSD's responder announced a reply of 70000 bytes, more than any answer asked for"
        );
        assert_eq!(
            Error::Version(2).to_string(),
            format!(
                "SSSD's responder speaks version 2 of its protocol, and atomos version {VERSION}"
            )
        );
    }
}
