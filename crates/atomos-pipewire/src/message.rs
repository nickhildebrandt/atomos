// SPDX-License-Identifier: Apache-2.0

//! A message of PipeWire's native protocol, version 3
//! (`doc/dox/internals/protocol.dox`, `connection.c`): a header of four
//! 32-bit words in the machine's own order -- the id of the object it is
//! for, its opcode in the top byte of the second word and the size of
//! what follows in the other 24 bits, its sequence number, and how many
//! descriptors came with it -- then its payload, one POD, and after that,
//! optionally, its footer, another.
//!
//! **The footer** carries what is not for the object the message is
//! for: a struct of opcodes, each an `Id`, and their arguments, each a
//! struct. Its one opcode today, 0 in either direction, is the registry's
//! generation (`protocol-footer.c`): the daemon counts every global it
//! makes, and tells a client the count in the next message after it
//! moved; the client tells it back the count it has read up to, and the
//! daemon then refuses an id of a global made after that count
//! (`ESTALE`): an id it reused for another object while the client still
//! meant the one before. The footer is read as the daemon reads it
//! (`pre_demarshal`, `module-protocol-native.c`): one that is no POD, or
//! no struct, is passed over; its pairs are read up to the first that is
//! no opcode and struct; an opcode this does not know, and arguments
//! after the generation's `Long` a later version may add, are passed
//! over. A footer said wrongly leaves its generation unread, and the
//! daemon then passes over, without a word, a permission for a global made
//! after the generation the client told -- so a footer beside a payload
//! that does not read is read all the same (`footer_beside_payload`),
//! and what matters is read back.

use crate::pod::{self, Value};

/// The header's length.
pub const HEADER: usize = 16;

/// The most a message's payload and footer hold together: what the 24
/// bits of its size count to.
pub const MOST_SIZE: usize = pod::MOST_LENGTH;

/// The footer's opcode of the registry's generation, in either direction.
const GENERATION: u32 = 0;

atomos_error::error! {
    /// Why bytes are not a message, or a message cannot be written.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Fewer bytes than the header and the size it says.
        #[error("the message needs {need} bytes where {have} are there")]
        Truncated {
            /// What its header says it takes, the header included.
            need: usize,
            /// The bytes there were.
            have: usize,
        },
        /// Bytes after the message's payload and footer.
        #[error("{count} bytes follow the message's footer")]
        Trailing {
            /// How many.
            count: usize,
        },
        /// The payload is not a POD.
        #[error("the message's payload is not a POD")]
        Payload(#[source] pod::Error),
        /// A payload and footer longer, written, than [`MOST_SIZE`].
        #[error("the message is {0} bytes long, more than the {MOST_SIZE} its size counts")]
        TooLong(usize),
    }
}

/// A message.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    /// The id of the object it is for: a proxy's on the client's side, a
    /// resource's on the daemon's.
    pub id: u32,
    /// What it is, of what the object's interface defines.
    pub opcode: u8,
    /// Its sequence number, which the sender counts up.
    pub sequence: u32,
    /// How many descriptors came with it, which its `Fd`s index.
    pub descriptors: u32,
    /// Its payload, a struct of its arguments.
    pub payload: Value,
    /// What its footer said.
    pub footer: Footer,
}

/// What a footer says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Footer {
    /// The registry's generation, where the footer carries it.
    pub generation: Option<u64>,
}

/// The four words of a message's header, where `input` holds them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Header {
    /// The object's id.
    pub(crate) id: u32,
    /// The opcode.
    pub(crate) opcode: u8,
    /// How many bytes follow the header.
    pub(crate) size: usize,
    /// The sequence number.
    pub(crate) sequence: u32,
    /// How many descriptors came with the message.
    pub(crate) descriptors: u32,
}

impl Header {
    /// The header `input` begins with, where it holds one.
    pub(crate) fn of(input: &[u8]) -> Option<Self> {
        let word = |at: usize| {
            input
                .get(at..at + 4)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u32::from_ne_bytes)
        };
        let second = word(4)?;
        Some(Self {
            id: word(0)?,
            opcode: second.to_be_bytes()[0],
            size: usize::try_from(second & 0x00FF_FFFF).unwrap_or(usize::MAX),
            sequence: word(8)?,
            descriptors: word(12)?,
        })
    }

    /// The length of the whole message, its header included.
    pub(crate) const fn length(&self) -> usize {
        HEADER + self.size
    }
}

/// The one message `input` is, whole.
///
/// # Errors
///
/// [`Error`] for what breaks the message's layout first.
pub fn read(input: &[u8]) -> Result<Message, Error> {
    let header = Header::of(input).ok_or(Error::Truncated {
        need: HEADER,
        have: input.len(),
    })?;
    if input.len() < header.length() {
        return Err(Error::Truncated {
            need: header.length(),
            have: input.len(),
        });
    }
    if input.len() > header.length() {
        return Err(Error::Trailing {
            count: input.len() - header.length(),
        });
    }
    let body = &input[HEADER..];
    let (payload, used) = pod::read_prefix(body).map_err(Error::Payload)?;
    let footer = footer_of(&body[used..]);
    Ok(Message {
        id: header.id,
        opcode: header.opcode,
        sequence: header.sequence,
        descriptors: header.descriptors,
        payload,
        footer,
    })
}

/// The footer of the whole frame `input` whose payload does not read:
/// found past the length the payload's own header says, as the daemon
/// finds it (`pw_protocol_native_connection_get_footer`), and read as any
/// footer is; nothing where that length leaves the frame.
pub(crate) fn footer_beside_payload(input: &[u8]) -> Footer {
    let body = input.get(HEADER..).unwrap_or_default();
    let length = body
        .get(0..4)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_ne_bytes)
        .and_then(|size| usize::try_from(size).ok())
        .and_then(|size| size.checked_add(8 + 7))
        .map(|end| end & !7);
    match length.and_then(|length| body.get(length..)) {
        Some(rest) => footer_of(rest),
        None => Footer::default(),
    }
}

/// What the footer `bytes` say, read as the daemon reads one: nothing
/// where they are no POD or no struct; its pairs of an opcode and a
/// struct up to the first that is none; the generation the first `Long`
/// of its struct.
fn footer_of(bytes: &[u8]) -> Footer {
    let mut said = Footer::default();
    let Ok(Value::Struct(fields)) = pod::read(bytes) else {
        return said;
    };
    for pair in fields.chunks(2) {
        match pair {
            [Value::Id(GENERATION), Value::Struct(arguments)] => {
                if let Some(Value::Long(generation)) = arguments.first() {
                    said.generation = Some(generation.cast_unsigned());
                }
            }
            [Value::Id(_), Value::Struct(_)] => {}
            _ => break,
        }
    }
    said
}

impl Message {
    /// The message written: its header, its payload and, where it says
    /// anything, its footer.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] where its payload and footer are longer than
    /// [`MOST_SIZE`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut written = vec![0; HEADER];
        self.payload.write(&mut written);
        if let Some(generation) = self.footer.generation {
            Value::Struct(vec![
                Value::Id(GENERATION),
                Value::Struct(vec![Value::Long(generation.cast_signed())]),
            ])
            .write(&mut written);
        }
        let size = written.len() - HEADER;
        if size > MOST_SIZE {
            return Err(Error::TooLong(size));
        }
        let second = (u32::from(self.opcode) << 24) | u32::try_from(size).unwrap_or(0);
        written[0..4].copy_from_slice(&self.id.to_ne_bytes());
        written[4..8].copy_from_slice(&second.to_ne_bytes());
        written[8..12].copy_from_slice(&self.sequence.to_ne_bytes());
        written[12..16].copy_from_slice(&self.descriptors.to_ne_bytes());
        Ok(written)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, Footer, HEADER, MOST_SIZE, Message, read};
    use crate::pod::{self, Value};

    /// A message's header as `protocol.dox` draws it: the id, the opcode
    /// in the top byte above the size, the sequence and the descriptors'
    /// count, four 32-bit words in the machine's order.
    fn header(id: u32, opcode: u32, size: u32, sequence: u32, descriptors: u32) -> Vec<u8> {
        [id, (opcode << 24) | size, sequence, descriptors]
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect()
    }

    /// `Core::Hello` with version 4, as `protocol.dox` lays its payload
    /// out: a struct of one `Int`.
    fn hello_payload() -> Vec<u8> {
        [
            16_u32.to_ne_bytes(),
            14_u32.to_ne_bytes(),
            4_u32.to_ne_bytes(),
            4_u32.to_ne_bytes(),
            4_u32.to_ne_bytes(),
            0_u32.to_ne_bytes(),
        ]
        .concat()
    }

    fn hello(sequence: u32) -> Message {
        Message {
            id: 0,
            opcode: 1,
            sequence,
            descriptors: 0,
            payload: Value::Struct(vec![Value::Int(4)]),
            footer: Footer::default(),
        }
    }

    /// Verifies: REQ-PIPEWIRE-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_message_is_its_header_of_four_words_and_its_payload() {
        let bytes = [header(0, 1, 24, 5, 0), hello_payload()].concat();
        assert_eq!(hello(5).encode(), Ok(bytes.clone()));
        assert_eq!(read(&bytes), Ok(hello(5)));
    }

    /// The generation's footer as `protocol.dox` lays it out: a struct of
    /// the opcode, an `Id`, and its struct of one `Long`.
    fn generation_footer(generation: i64) -> Vec<u8> {
        Value::Struct(vec![
            Value::Id(0),
            Value::Struct(vec![Value::Long(generation)]),
        ])
        .encode()
        .expect("short")
    }

    /// Verifies: REQ-PIPEWIRE-4, REQ-PIPEWIRE-7. Technique: partition. Oracle: specification.
    #[test]
    fn the_registry_s_generation_travels_in_the_footer_after_the_payload() {
        let footer = generation_footer(41);
        let size = u32::try_from(24 + footer.len()).expect("short");
        let bytes = [header(0, 1, size, 2, 0), hello_payload(), footer].concat();
        let message = Message {
            footer: Footer {
                generation: Some(41),
            },
            ..hello(2)
        };
        assert_eq!(message.encode(), Ok(bytes.clone()));
        assert_eq!(read(&bytes), Ok(message));
    }

    /// Verifies: REQ-PIPEWIRE-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_footer_s_opcode_this_does_not_know_is_passed_over_as_the_daemon_passes_it() {
        let footer = Value::Struct(vec![
            Value::Id(7),
            Value::Struct(vec![Value::Int(1)]),
            Value::Id(0),
            Value::Struct(vec![Value::Long(3)]),
        ])
        .encode()
        .expect("short");
        let size = u32::try_from(24 + footer.len()).expect("short");
        let bytes = [header(0, 1, size, 0, 0), hello_payload(), footer].concat();
        assert_eq!(
            read(&bytes).map(|message| message.footer),
            Ok(Footer {
                generation: Some(3)
            })
        );
    }

    /// Verifies: REQ-PIPEWIRE-4, REQ-PIPEWIRE-7. Technique: partition. Oracle: specification.
    #[test]
    fn a_footer_beside_a_payload_that_does_not_read_is_found_by_the_payload_s_length() {
        let footer = Value::Struct(vec![Value::Id(0), Value::Struct(vec![Value::Long(9)])])
            .encode()
            .expect("short");
        // A payload of an unknown type, eight bytes of its body said.
        let payload = [8_u32.to_ne_bytes(), 0_u32.to_ne_bytes(), [0; 4], [0; 4]].concat();
        let size = u32::try_from(payload.len() + footer.len()).expect("short");
        let frame = [header(3, 0, size, 0, 0), payload.clone(), footer].concat();
        assert!(matches!(read(&frame), Err(Error::Payload(_))));
        assert_eq!(super::footer_beside_payload(&frame).generation, Some(9));
        // A length past the frame, and no body at all: nothing.
        let mut past = frame.clone();
        past[HEADER..HEADER + 4].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert_eq!(super::footer_beside_payload(&past), Footer::default());
        assert_eq!(
            super::footer_beside_payload(&header(3, 0, 0, 0, 0)),
            Footer::default()
        );
        let alone = [header(3, 0, 16, 0, 0), payload].concat();
        assert_eq!(super::footer_beside_payload(&alone), Footer::default());
    }

    /// Verifies: REQ-PIPEWIRE-4. Technique: partition. Oracle: specification.
    #[test]
    fn a_footer_is_read_as_the_daemon_reads_one_up_to_what_it_cannot_read() {
        let generation = |arguments: Vec<Value>| vec![Value::Id(0), Value::Struct(arguments)];
        let cases: [(Vec<u8>, Option<u64>); 8] = [
            (Value::Int(1).encode().expect("short"), None),
            (vec![0; 8], None),
            (
                Value::Struct(vec![Value::Id(0)]).encode().expect("short"),
                None,
            ),
            (
                Value::Struct(vec![Value::Int(0), Value::Struct(Vec::new())])
                    .encode()
                    .expect("short"),
                None,
            ),
            (
                Value::Struct(generation(vec![Value::Int(3)]))
                    .encode()
                    .expect("short"),
                None,
            ),
            (
                Value::Struct(vec![Value::Id(0), Value::Long(3)])
                    .encode()
                    .expect("short"),
                None,
            ),
            // Arguments a later version may add after the `Long`.
            (
                Value::Struct(generation(vec![Value::Long(7), Value::Int(1)]))
                    .encode()
                    .expect("short"),
                Some(7),
            ),
            // The pairs before the first that is none are read.
            (
                Value::Struct([generation(vec![Value::Long(5)]), vec![Value::Int(9)]].concat())
                    .encode()
                    .expect("short"),
                Some(5),
            ),
        ];
        for (footer, said) in cases {
            let size = u32::try_from(24 + footer.len()).expect("short");
            let bytes = [header(0, 1, size, 0, 0), hello_payload(), footer].concat();
            assert_eq!(
                read(&bytes).map(|message| message.footer.generation),
                Ok(said)
            );
        }
    }

    /// Verifies: REQ-PIPEWIRE-4. Technique: partition. Oracle: specification.
    #[test]
    fn every_frame_outside_the_layout_is_refused_by_its_cause() {
        let whole = [header(0, 1, 24, 0, 0), hello_payload()].concat();
        assert_eq!(
            read(&whole[..10]),
            Err(Error::Truncated {
                need: HEADER,
                have: 10
            })
        );
        assert_eq!(
            read(&whole[..30]),
            Err(Error::Truncated { need: 40, have: 30 })
        );
        assert_eq!(
            read(&[whole.clone(), vec![0; 3]].concat()),
            Err(Error::Trailing { count: 3 })
        );
        let not_a_pod = [header(0, 1, 8, 0, 0), vec![0; 8]].concat();
        assert_eq!(
            read(&not_a_pod),
            Err(Error::Payload(pod::Error::UnknownType(0)))
        );
    }

    /// Verifies: REQ-PIPEWIRE-3, REQ-PIPEWIRE-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_message_is_written_up_to_what_its_size_counts_and_no_longer() {
        // A struct's header, a bytes' header, the bytes padded: the longest
        // payload a multiple of eight at most the bound.
        let longest = (MOST_SIZE / 8) * 8 - 16;
        let mut message = Message {
            payload: Value::Struct(vec![Value::Bytes(vec![0; longest])]),
            ..hello(0)
        };
        let bytes = message.encode().expect("fits");
        assert_eq!(bytes.len(), HEADER + longest + 16);
        let second = u32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        assert_eq!(
            second >> 24,
            1,
            "the opcode in the top byte of the second word"
        );
        message.payload = Value::Struct(vec![Value::Bytes(vec![0; longest + 8])]);
        assert_eq!(message.encode(), Err(Error::TooLong(longest + 24)));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PIPEWIRE-4. Technique: property. Oracle: relation.
        #[test]
        fn any_message_written_reads_as_itself(
            id in any::<u32>(),
            opcode in any::<u8>(),
            sequence in any::<u32>(),
            descriptors in any::<u32>(),
            fields in proptest::collection::vec(any::<i32>(), 0..6),
            generation in proptest::option::of(any::<u64>()),
        ) {
            let message = Message {
                id,
                opcode,
                sequence,
                descriptors,
                payload: Value::Struct(fields.into_iter().map(Value::Int).collect()),
                footer: Footer { generation },
            };
            let bytes = message.encode().expect("short");
            prop_assert_eq!(read(&bytes), Ok(message));
        }

        /// Verifies: REQ-PIPEWIRE-4. Technique: property. Oracle: invariant.
        #[test]
        fn any_bytes_are_read_as_a_message_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..80)) {
            if let Ok(message) = read(&bytes) {
                let written = message.encode().expect("no longer than read");
                prop_assert_eq!(read(&written), Ok(message));
            }
        }
    }
}
