// SPDX-License-Identifier: Apache-2.0

//! A multicast DNS message (RFC 6762 section 18), read and written by
//! atomos-dns's one codec of DNS's wire format (decision 0271): what mDNS
//! adds to it here.
//!
//! A message whose operation is not a query, or whose response code is not
//! success, is refused, as RFC 6762 sections 18.3 and 18.11 have it
//! ignored, whole or, where its datagram was cut, as far as it was kept
//! ([`read_cut`]). A query is written with no flags; a class's top bit is the
//! question's "unicast response wanted" and the record's "cache flush"
//! (sections 5.4 and 10.2), which atomos-dns reads. An instance of a
//! service is one label below it (RFC 6763 section 4.1), and of a name
//! spelled several ways one is taken by [`spelling_order`].

use std::cmp::Ordering;

use atomos_dns::message::{self, Message, OPCODE_QUERY, Question, RCODE_NOERROR};
use atomos_dns::name::Name;

atomos_error::error! {
    /// Why a datagram is no mDNS message to read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Malformed {
        /// It is no DNS message, as atomos-dns's one reader reads one.
        #[error("no DNS message")]
        Wire(#[from] atomos_dns::Error),
        /// Its operation is not a standard query, which every receiver ignores
        /// (RFC 6762 section 18.3).
        #[error("the operation {0}, which every receiver ignores (RFC 6762, section 18.3)")]
        Operation(u8),
        /// It says a response code, which every receiver ignores (RFC 6762
        /// section 18.11).
        #[error("the response code {0}, which every receiver ignores (RFC 6762, section 18.11)")]
        ResponseCode(u8),
    }
}

/// The mDNS message `input` is (CONTRIBUTING §5d rule 17).
///
/// # Errors
///
/// [`Malformed`] for anything that is no DNS message, and for one whose
/// operation or response code mDNS ignores.
pub fn read(input: &[u8]) -> Result<Message, Malformed> {
    held(message::read(input)?)
}

/// The mDNS message whose first bytes `kept` are, where more of its
/// datagram crossed than was kept -- a capture's snapshot length, or the
/// first fragment of several: every question and record read whole within
/// them, as [`atomos_dns::message::read_prefix`] reads them.
///
/// # Errors
///
/// [`Malformed`] as [`read`] says it of what was kept, and
/// [`atomos_dns::Fault::TrailingBytes`] for a message that ends within
/// them, as more of the datagram followed it.
pub fn read_cut(kept: &[u8]) -> Result<Message, Malformed> {
    let prefix = message::read_prefix(kept)?;
    if prefix.is_whole() {
        return Err(Malformed::Wire(atomos_dns::Error::new(
            kept.len(),
            atomos_dns::Fault::TrailingBytes,
        )));
    }
    held(prefix.message)
}

/// `message`, where its operation and its response code are those mDNS
/// reads.
fn held(message: Message) -> Result<Message, Malformed> {
    let (opcode, rcode) = (message.flags.opcode(), message.flags.rcode());
    if opcode != OPCODE_QUERY {
        return Err(Malformed::Operation(opcode));
    }
    if rcode != RCODE_NOERROR {
        return Err(Malformed::ResponseCode(rcode));
    }
    Ok(message)
}

/// A query of `questions`, its identifier `id`, with no flags.
///
/// # Errors
///
/// [`atomos_dns::Error`] for more than 65,535 questions, which no message
/// counts.
pub fn query(id: u16, questions: &[Question]) -> Result<Vec<u8>, atomos_dns::Error> {
    Message {
        id,
        questions: questions.to_vec(),
        ..Message::default()
    }
    .multicast_bytes()
}

/// Whether `name` is the name of an instance of `service`: one label
/// directly below it.
#[must_use]
pub fn is_instance_of(name: &Name, service: &Name) -> bool {
    name.label_count() == service.label_count() + 1 && name.is_within(service)
}

/// An order of names that tells apart those equal without regard to case:
/// theirs first, then the bytes of their labels as they are, from the left.
/// Of a name spelled several ways the first in it is taken, whatever order
/// they came in.
#[must_use]
pub fn spelling_order(name: &Name, other: &Name) -> Ordering {
    name.cmp(other)
        .then_with(|| name.labels().cmp(other.labels()))
}

/// The first label of `name` as text, for a person: a byte sequence that
/// is no UTF-8 shown as U+FFFD, nothing escaped; empty for the root.
#[must_use]
pub fn first_label_text(name: &Name) -> String {
    name.labels()
        .next()
        .map_or_default(|label| String::from_utf8_lossy(label).into_owned())
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use atomos_dns::message::{CLASS_IN, Flags, MULTICAST_BIT, Question, TYPE_PTR};
    use atomos_dns::name::Name;

    use super::{
        Malformed, first_label_text, is_instance_of, query, read, read_cut, spelling_order,
    };

    /// `text` as a name, which it is.
    fn name(text: &str) -> Name {
        text.parse().expect("a name")
    }

    /// A header of `flags` and no section.
    fn header(flags: u16) -> Vec<u8> {
        [&[0, 7][..], &flags.to_be_bytes(), &[0; 8]].concat()
    }

    #[test]
    fn a_query_is_written_with_no_flags_and_its_questions_whole() {
        let question = Question {
            name: name("_uscan._tcp.local"),
            kind: TYPE_PTR,
            class: CLASS_IN | MULTICAST_BIT,
        };
        let bytes = query(0x1234, std::slice::from_ref(&question)).expect("written");
        assert_eq!(&bytes[..12], &[0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            &bytes[12..],
            b"\x06_uscan\x04_tcp\x05local\x00\x00\x0c\x80\x01",
            "the name uncompressed, then PTR and IN with the QU bit"
        );
        let read = read(&bytes).expect("a message");
        assert_eq!(read.flags, Flags::default());
        assert_eq!(read.questions, [question]);
        assert!(read.questions[0].unicast_response());
        assert!(
            query(1, &vec![read.questions[0].clone(); 65_536]).is_err(),
            "more questions than a header counts"
        );
    }

    #[test]
    fn a_message_mdns_ignores_is_refused_for_why() {
        assert_eq!(
            read(&[0; 11]),
            Err(Malformed::Wire(atomos_dns::Error::new(
                0,
                atomos_dns::Fault::HeaderCutShort
            )))
        );
        assert_eq!(read(&header(0x2800)), Err(Malformed::Operation(5)));
        assert_eq!(read(&header(0x8403)), Err(Malformed::ResponseCode(3)));
        assert!(
            read(&header(0x8400)).is_ok_and(|message| message.flags.bits() == 0x8400),
            "an empty response"
        );
        assert_eq!(
            Malformed::Operation(5).to_string(),
            "the operation 5, which every receiver ignores (RFC 6762, section 18.3)"
        );
        assert_eq!(
            Malformed::ResponseCode(3).to_string(),
            "the response code 3, which every receiver ignores (RFC 6762, section 18.11)"
        );
    }

    /// Verifies: STD-SEC-59. Technique: boundary. Oracle: specification.
    ///
    /// A datagram the capture or a fragmentation cut is read as far as it
    /// was kept (RFC 6762 section 18 over RFC 791 section 3.2), held to the
    /// same header rules, and one whose message ends within the kept bytes
    /// is refused, as more followed it: a cut within a question, within the
    /// header, and exactly at the message's end.
    #[test]
    fn a_cut_datagram_is_read_as_far_as_it_was_kept() {
        let question = Question {
            name: name("_ipp._tcp.local"),
            kind: TYPE_PTR,
            class: CLASS_IN,
        };
        let bytes = query(9, &[question.clone(), question]).expect("written");
        let one = 12 + 21;
        let cut = read_cut(&bytes[..one + 3]).expect("the first question whole");
        assert_eq!(
            cut.questions.len(),
            1,
            "the second ends past the kept bytes"
        );
        assert_eq!(
            read_cut(&bytes),
            Err(Malformed::Wire(atomos_dns::Error::new(
                bytes.len(),
                atomos_dns::Fault::TrailingBytes
            ))),
            "a message that ends within what was kept, while more followed"
        );
        let mut operation = bytes.clone();
        operation[2] = 0x28;
        assert_eq!(
            read_cut(&operation[..one + 3]),
            Err(Malformed::Operation(5))
        );
        assert_eq!(
            read_cut(&bytes[..5]),
            Err(Malformed::Wire(atomos_dns::Error::new(
                0,
                atomos_dns::Fault::HeaderCutShort
            )))
        );
    }

    #[test]
    fn an_instance_is_one_label_below_its_service() {
        let service = name("_USCAN._tcp.local");
        assert!(is_instance_of(&name("Scanner._uscan._tcp.LOCAL"), &service));
        assert!(!is_instance_of(&service, &service));
        assert!(!is_instance_of(
            &name("a.Scanner._uscan._tcp.local"),
            &service
        ));
        assert!(!is_instance_of(&name("Scanner._ipp._tcp.local"), &service));
    }

    #[test]
    fn names_equal_without_case_are_told_apart_by_their_spelling() {
        let upper = name("Printer.LOCAL");
        let lower = name("printer.local");
        assert_eq!(upper, lower);
        assert_eq!(spelling_order(&upper, &lower), Ordering::Less);
        assert_eq!(spelling_order(&lower, &upper), Ordering::Greater);
        assert_eq!(spelling_order(&upper, &upper), Ordering::Equal);
        assert_eq!(
            spelling_order(&name("a.local"), &name("B.local")),
            Ordering::Less,
            "names unequal without case keep their own order"
        );
    }

    #[test]
    fn an_instance_s_label_is_shown_as_its_text() {
        let service = name("_uscan._tcp.local");
        let instance = Name::below(b"Canon v1.2 (Office)", &service).expect("a name");
        assert_eq!(first_label_text(&instance), "Canon v1.2 (Office)");
        let raw = Name::below(&[0xFF; 3], &service).expect("any bytes");
        assert_eq!(first_label_text(&raw), "\u{FFFD}\u{FFFD}\u{FFFD}");
        assert_eq!(first_label_text(&Name::root()), "", "the root has no label");
    }
}
