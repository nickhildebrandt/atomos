// SPDX-License-Identifier: Apache-2.0

//! Generic netlink (genetlink): the families the kernel registers under a
//! name -- ethtool, nl80211, `wireguard` and every other -- each a number of
//! the kernel's choosing that its controller says, framed and read on this
//! crate's one framing (decision 0312; the record of this block).
//!
//! A generic message is a netlink message whose type is the family's number,
//! then `struct genlmsghdr` -- the command, the family's version and two
//! bytes reserved -- then the command's attributes. So:
//!
//! - [`Family`]: a family's messages as atomos reads them, by its name and
//!   version, read from the command and its attributes.
//! - [`Command`]: a request of a family, its number not yet known; given
//!   it, a [`Generic`] request the framer frames ([`crate::Requests`]).
//! - [`Generic`]: an answer's message of a family, as [`crate::Answer`]
//!   reads it: the family's number it came with, and the family's message.
//! - [`controller`]: the controller (`nlctrl`), whose number is fixed, the
//!   one family that names the others: a family's number, version and
//!   multicast groups by its name ([`controller::Families`]).
//!
//! A message that is not the family's -- a command it does not read, an
//! attribute of the wrong size -- refuses the answer whole, as every reader
//! of this crate does (REQ-NETLINK-4).

pub mod controller;

use crate::attributes::{Keyed, Malformed, Overlong, Writer};
use crate::{Buffer, Payload, Readable};

/// The size of `struct genlmsghdr`: the command, the version, two bytes
/// reserved.
const HEADER: usize = 4;

/// A generic family's messages, as atomos reads them.
pub trait Family: Sized {
    /// The name the family is registered under, which the controller
    /// resolves to its number.
    const NAME: &'static str;

    /// The version of the family's messages atomos writes
    /// (`genlmsghdr.version`).
    const VERSION: u8;

    /// The reader of the family's messages of `command`, from their
    /// attributes; none for a command the reader does not read. The one
    /// list of the commands read: an answer of another is refused
    /// ([`Family::read`]), an announcement of another passed over
    /// ([`crate::Announcement`]).
    fn reader(command: u8) -> Option<Reader<Self>>;

    /// The family's message of `command`, read from its attributes.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a command the reader does not read, and for
    /// attributes it cannot.
    fn read(command: u8, attributes: &[u8]) -> Result<Self, Malformed> {
        Self::reader(command).ok_or(Malformed)?(attributes)
    }
}

/// What reads a family's message of one command from its attributes.
pub type Reader<F> = fn(&[u8]) -> Result<F, Malformed>;

/// A request of a family, its number not yet known: the command, and its
/// attributes written. Its attributes are the [`Buffer`] they were written
/// in, wiped when it goes, and its `Debug` says their length alone, as
/// they may hold a secret (a WireGuard key).
#[derive(Clone, PartialEq, Eq)]
pub struct Command {
    code: u8,
    version: u8,
    attributes: Buffer,
}

impl std::fmt::Debug for Command {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Command")
            .field("code", &self.code)
            .field("version", &self.version)
            .field("attributes", &self.attributes.len())
            .finish()
    }
}

impl Command {
    /// `command` of the family `F`, with the attributes `written` writes.
    ///
    /// # Errors
    ///
    /// [`Overlong`] where an attribute was longer than its length can say.
    pub fn of<F: Family>(command: u8, written: impl FnOnce(&mut Writer)) -> Result<Self, Overlong> {
        let mut writer = Writer::new();
        written(&mut writer);
        Ok(Self {
            code: command,
            version: F::VERSION,
            attributes: writer.bytes()?,
        })
    }

    /// `command` of the family `F`, with the attributes `written` writes by
    /// a writer that may write a key ([`Keyed`]): the one way a command
    /// carries a key, whose attributes are wiped from the key on and lent
    /// to a caller, never handed on as a vector.
    ///
    /// # Errors
    ///
    /// [`Overlong`] where an attribute was longer than its length can say.
    pub fn keyed<F: Family>(
        command: u8,
        written: impl FnOnce(&mut Writer<Keyed>),
    ) -> Result<Self, Overlong> {
        let mut writer = Writer::keyed();
        written(&mut writer);
        Ok(Self {
            code: command,
            version: F::VERSION,
            attributes: writer.bytes()?,
        })
    }

    /// Its command.
    #[must_use]
    pub fn command(&self) -> u8 {
        self.code
    }

    /// Its attributes, written.
    #[must_use]
    pub fn attributes(&self) -> &[u8] {
        &self.attributes
    }

    /// The request, to the family of number `family`.
    #[must_use]
    pub fn to(self, family: u16) -> Generic<Self> {
        Generic {
            family,
            message: self,
        }
    }
}

/// A message of a generic family: the family's number, which is the
/// netlink message's type, and the family's message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generic<M> {
    /// The family's number.
    pub family: u16,
    /// The family's message.
    pub message: M,
}

impl Payload for Generic<Command> {
    fn message_type(&self) -> u16 {
        self.family
    }

    fn write(&self, bytes: &mut Buffer) {
        bytes.extend_from_slice(&[self.message.code, self.message.version, 0, 0]);
        bytes.extend_from_buffer(&self.message.attributes);
    }
}

impl<F: Family> Readable for Generic<F> {
    fn read(message_type: u16, payload: &[u8]) -> Result<Self, Malformed> {
        let (genl, attributes) = payload.split_at_checked(HEADER).ok_or(Malformed)?;
        Ok(Self {
            family: message_type,
            message: F::read(genl[0], attributes)?,
        })
    }
}

impl<F: Family> crate::Announcement for Generic<F> {
    /// A message of a command `F` reads; one too short to say its command
    /// is read, and refused.
    fn reads(_: u16, payload: &[u8]) -> bool {
        payload
            .first()
            .is_none_or(|command| F::reader(*command).is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::{Command, Family, Generic, Reader};
    use crate::attributes::{Malformed, Overlong, Writer, read};
    use crate::flags::{DUMP, MULTIPART};
    use crate::{Buffer, Heard, Payload, Readable, Requests, frame};

    /// A family of the tests' own: command 1 carries one number.
    #[derive(Debug, PartialEq, Eq)]
    struct Counted(u32);

    impl Family for Counted {
        const NAME: &'static str = "counted";
        const VERSION: u8 = 2;

        fn reader(command: u8) -> Option<Reader<Self>> {
            let reader: Reader<Self> = match command {
                1 => |attributes| match read(attributes)?.as_slice() {
                    [one] => Ok(Self(one.u32()?)),
                    _ => Err(Malformed),
                },
                _ => return None,
            };
            Some(reader)
        }
    }

    /// Verifies: REQ-NETLINK-21. Technique: partition. Oracle: specification.
    /// `genetlink.h`: the family's number as the message's type, then the
    /// command, the version and two bytes reserved, then the attributes.
    #[test]
    fn a_command_is_framed_to_its_family_s_number() {
        let command = Command::of::<Counted>(1, |writer| {
            writer.u32(1, 7);
        })
        .expect("written");
        assert_eq!(command.command(), 1);
        assert_eq!(command.attributes(), [8, 0, 1, 0, 7, 0, 0, 0]);
        let request = Requests::default().framed(&command.to(0x1d), DUMP);
        let bytes = request.bytes();
        assert_eq!(u16::from_ne_bytes([bytes[4], bytes[5]]), 0x1d);
        assert_eq!(&bytes[16..20], [1, 2, 0, 0]);
        assert_eq!(&bytes[20..], [8, 0, 1, 0, 7, 0, 0, 0]);
        assert_eq!(
            Command::of::<Counted>(1, |writer| {
                writer.put(1, &vec![0; 70_000]);
            }),
            Err(Overlong)
        );
    }

    /// Verifies: REQ-NETLINK-30. Technique: partition. Oracle: specification.
    /// A command, its framed request and the writer of its attributes say
    /// how much they hold and never what, as their bytes may be a secret:
    /// here a key of the byte 0xab.
    #[test]
    fn a_request_s_bytes_are_never_said() {
        let mut writer = Writer::new();
        writer.put(1, &[0xab; 32]);
        assert_eq!(
            format!("{writer:?}"),
            "Writer { length: 36, overlong: false }"
        );
        let command = Command::of::<Counted>(1, |writer| {
            writer.put(1, &[0xab; 32]);
        })
        .expect("written");
        assert_eq!(
            format!("{command:?}"),
            "Command { code: 1, version: 2, attributes: 36 }"
        );
        let request = Requests::default().framed(&command.to(0x1d), 0);
        assert_eq!(format!("{request:?}"), "Request { sequence: 1, bytes: 56 }");
        // Grown far past its first room, a writer still holds what it was
        // given, in order.
        let mut grown = Writer::new();
        for byte in 0..=u8::MAX {
            grown.put(1, &[byte; 60]);
        }
        let bytes = grown.bytes().expect("written");
        assert_eq!(bytes.len(), 256 * 64);
        assert!(
            bytes
                .chunks(64)
                .enumerate()
                .all(|(byte, chunk)| chunk[4..].iter().all(|said| usize::from(*said) == byte))
        );
    }

    /// Verifies: REQ-NETLINK-21, REQ-NETLINK-2. Technique: partition. Oracle: specification.
    /// An answer's message is read as the family's, with the number it
    /// came by; a command the family does not read, or a message shorter
    /// than the generic header, refuses the answer.
    #[test]
    fn an_answer_s_message_is_read_as_its_family_s() {
        let mut requests = Requests::default();
        let asked = requests.framed(
            &Command::of::<Counted>(1, |_| {}).expect("written").to(0x1d),
            DUMP,
        );
        let message = |command: u8, attributes: Buffer| {
            let reply = Generic {
                family: 0x1d,
                message: Command {
                    code: command,
                    version: 2,
                    attributes,
                },
            };
            let mut payload = Buffer::new();
            reply.write(&mut payload);
            frame(reply.message_type(), MULTIPART, asked.sequence(), &payload)
        };
        let mut writer = Writer::new();
        writer.u32(1, 9);
        let attributes = writer.bytes().expect("written");
        let mut answer = asked.answer();
        let mut read = Vec::new();
        let heard = answer.read(
            &message(1, attributes.clone()),
            |message: Generic<Counted>| {
                read.push(message);
            },
        );
        assert_eq!(heard.expect("read"), Heard::Continues);
        assert_eq!(
            read,
            [Generic {
                family: 0x1d,
                message: Counted(9)
            }]
        );
        let mut answer = asked.answer();
        let refused = answer.read(&message(2, attributes), |_: Generic<Counted>| {});
        assert!(matches!(refused, Err(crate::Error::Undecodable)));
        let short = Generic::<Counted>::read(0x1d, &[1, 2, 0]);
        assert_eq!(short, Err(Malformed));
    }
}
