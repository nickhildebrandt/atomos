// SPDX-License-Identifier: Apache-2.0

//! DNS messages as the update needs them (RFC 1035 §4): names written whole,
//! names read back through compression pointers, and the records of the
//! sections a server answers with.

/// The header, before the first section.
pub const HEADER: usize = 12;

/// A resource record's type: an address.
pub const TYPE_A: u16 = 1;
/// The start of a zone's authority.
pub const TYPE_SOA: u16 = 6;
/// A transaction signature (RFC 8945).
pub const TYPE_TSIG: u16 = 250;
/// The class of the internet.
pub const CLASS_IN: u16 = 1;
/// Any class: in an update, the deletion of a whole `RRset` (RFC 2136 §2.5.2);
/// a TSIG record's own.
pub const CLASS_ANY: u16 = 255;

/// What could not be read out of a message.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("a DNS message that is not one: {0}")]
pub struct Malformed(pub &'static str);

/// `name` as it goes on the wire: each label after its length, a zero after
/// the last -- lowercased, which is the canonical form TSIG hashes (RFC 4034
/// §6.2) and a name a server compares without regard to case anyway.
///
/// # Errors
///
/// [`Malformed`] for an empty label or one longer than 63, or a name longer
/// than the 255 bytes a message can carry (RFC 1035 §2.3.4).
pub fn name(text: &str) -> Result<Vec<u8>, Malformed> {
    let mut out = Vec::with_capacity(text.len() + 2);
    for label in text.trim_end_matches('.').split('.') {
        let length = u8::try_from(label.len())
            .ok()
            .filter(|length| (1..=63).contains(length))
            .ok_or(Malformed("a label that is empty or longer than 63"))?;
        out.push(length);
        out.extend(label.bytes().map(|byte| byte.to_ascii_lowercase()));
    }
    out.push(0);
    if out.len() > 255 {
        return Err(Malformed("a name longer than 255 bytes"));
    }
    Ok(out)
}

/// The name at `at` in `message`, lowercased and dotted, and where what
/// follows it begins.
///
/// # Errors
///
/// [`Malformed`] for a name that runs past the message, or pointers that go
/// round.
pub fn read_name(message: &[u8], mut at: usize) -> Result<(String, usize), Malformed> {
    let mut labels: Vec<String> = Vec::new();
    let mut after = None;
    // A pointer goes back; more jumps than the message has bytes go round.
    for _ in 0..message.len() {
        let length = *message.get(at).ok_or(Malformed("a name past the end"))?;
        match length {
            0 => {
                return Ok((labels.join("."), after.unwrap_or(at + 1)));
            }
            1..=63 => {
                let label = message
                    .get(at + 1..at + 1 + usize::from(length))
                    .ok_or(Malformed("a label past the end"))?;
                labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
                at += 1 + usize::from(length);
            }
            0xC0..=0xFF => {
                let low = *message
                    .get(at + 1)
                    .ok_or(Malformed("a pointer cut short"))?;
                after.get_or_insert(at + 2);
                at = usize::from(u16::from_be_bytes([length & 0x3F, low]));
            }
            _ => return Err(Malformed("a label type that is not one")),
        }
    }
    Err(Malformed("pointers that go round"))
}

/// One resource record, as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Its owner.
    pub name: String,
    /// Its type.
    pub kind: u16,
    /// Its class.
    pub class: u16,
    /// Where it begins in the message.
    pub start: usize,
    /// Where its data begins, and how long it is.
    pub data: std::ops::Range<usize>,
}

/// The question and the records of `message`, each section in turn: the
/// answers, the authority and the additional records, after skipping the
/// question.
///
/// # Errors
///
/// [`Malformed`] for a message cut short.
pub fn records(message: &[u8]) -> Result<[Vec<Record>; 3], Malformed> {
    if message.len() < HEADER {
        return Err(Malformed("shorter than a header"));
    }
    let count = |at: usize| usize::from(u16::from_be_bytes([message[at], message[at + 1]]));
    let mut at = HEADER;
    for _ in 0..count(4) {
        let (_, after) = read_name(message, at)?;
        at = after + 4;
    }
    let mut sections: [Vec<Record>; 3] = Default::default();
    for (section, counted) in sections.iter_mut().zip([count(6), count(8), count(10)]) {
        for _ in 0..counted {
            let start = at;
            let (name, after) = read_name(message, at)?;
            let fixed = message
                .get(after..after + 10)
                .ok_or(Malformed("a record cut short"))?;
            let kind = u16::from_be_bytes([fixed[0], fixed[1]]);
            let class = u16::from_be_bytes([fixed[2], fixed[3]]);
            let length = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
            let data = after + 10..after + 10 + length;
            if data.end > message.len() {
                return Err(Malformed("a record's data past the end"));
            }
            at = data.end;
            section.push(Record {
                name,
                kind,
                class,
                start,
                data,
            });
        }
    }
    Ok(sections)
}

/// The response code a message carries, from its header.
#[must_use]
pub fn rcode(message: &[u8]) -> u8 {
    message.get(3).map_or(0, |flags| flags & 0x0F)
}

#[cfg(test)]
mod tests {
    use super::{Malformed, name, read_name, records};

    #[test]
    fn a_name_is_its_labels_each_after_its_length() {
        assert_eq!(
            name("Office.Example.COM.").expect("a name"),
            b"\x06office\x07example\x03com\x00"
        );
        assert!(name("a..b").is_err());
        assert!(name(&"x".repeat(64)).is_err());
        let longest = ["x".repeat(63).as_str(); 4].join(".");
        assert_eq!(name(&longest[..253]).map(|written| written.len()), Ok(255));
        assert!(name(&longest[..255]).is_err());
    }

    #[test]
    fn a_name_is_read_through_its_pointers_and_never_round_them() {
        // "example.com" at 12, then "office" pointing back at it.
        let mut message = vec![0u8; 12];
        message.extend_from_slice(b"\x07example\x03com\x00");
        message.extend_from_slice(b"\x06office\xC0\x0C");
        assert_eq!(
            read_name(&message, 25).expect("read"),
            ("office.example.com".to_owned(), 34)
        );
        // A pointer to itself.
        let round = [0u8, 0, 0xC0, 0x02];
        assert_eq!(
            read_name(&round, 2),
            Err(Malformed("pointers that go round"))
        );
        // The label types that are neither a length nor a pointer, 01 and 10
        // in the top bits (RFC 6891 section 5): neither is read.
        for reserved in [0x40u8, 0x80] {
            assert_eq!(
                read_name(&[reserved, 0], 0),
                Err(Malformed("a label type that is not one"))
            );
        }
    }

    proptest::proptest! {
        #[test]
        fn no_answer_makes_the_reader_panic(
            message in proptest::collection::vec(proptest::num::u8::ANY, 0..600),
            at in 0usize..600,
        ) {
            let _ = records(&message);
            let _ = read_name(&message, at);
        }

        #[test]
        fn a_name_written_is_read_back_lowercased(
            labels in proptest::collection::vec("[A-Za-z0-9-]{1,63}", 1..5),
        ) {
            let text = labels.join(".");
            if let Ok(written) = name(&text) {
                proptest::prop_assert_eq!(
                    read_name(&written, 0),
                    Ok((text.to_ascii_lowercase(), written.len()))
                );
            } else {
                proptest::prop_assert!(text.len() > 253, "{text}");
            }
        }
    }

    #[test]
    fn a_message_cut_short_is_refused_rather_than_read_past() {
        assert!(records(&[0u8; 5]).is_err());
        // One answer said, none there.
        let mut message = vec![0u8; 12];
        message[7] = 1;
        assert_eq!(records(&message), Err(Malformed("a name past the end")));
        // One answer there, whose data is said to be longer than the rest:
        // the root name, A, IN, a time to live, and four bytes said, two
        // there.
        message.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0]);
        assert_eq!(
            records(&message),
            Err(Malformed("a record's data past the end"))
        );
        // And with all four: read.
        message.extend_from_slice(&[0, 1]);
        let [answers, _, _] = records(&message).expect("read");
        assert_eq!(answers[0].data, 23..27);
    }
}
