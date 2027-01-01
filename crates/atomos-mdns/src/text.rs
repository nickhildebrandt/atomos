// SPDX-License-Identifier: Apache-2.0

//! The key/value pairs of a DNS-SD TXT record (RFC 6763 section 6): each
//! string a key, an `=` and its value, or a key alone. A key is printable
//! US-ASCII without `=` and is compared without regard to case, so it is
//! kept in lower case; the first pair of a key counts and a later one is
//! passed over (section 6.4); a string without a key -- empty, or that
//! begins with `=` -- or whose key is not printable ASCII is skipped. A
//! value is bytes, which may be anything (section 6.5).

use std::collections::BTreeMap;

/// The most bytes of a TXT record's data kept, each string's length byte
/// counted: more is refused (SC-15). RFC 6763 section 6.2 advises at most
/// 1,300, which keeps a response within an Ethernet frame.
pub const LONGEST: usize = 1_300;

atomos_error::error! {
    /// A TXT record longer than [`LONGEST`].
    #[error("a TXT record of {length} bytes, more than the 1,300 kept")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Oversized {
        /// How many bytes its data had.
        pub length: usize,
    }
}

/// The pairs of a TXT record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Text {
    pairs: BTreeMap<String, Vec<u8>>,
}

/// The pairs `strings` say, a TXT record's strings.
///
/// # Errors
///
/// [`Oversized`] where the record's data, `strings` each after its length
/// byte, is longer than [`LONGEST`].
pub fn read(strings: &[Vec<u8>]) -> Result<Text, Oversized> {
    let length = strings.iter().map(|string| 1 + string.len()).sum();
    if length > LONGEST {
        return Err(Oversized { length });
    }
    let mut pairs = BTreeMap::new();
    for string in strings {
        let (key, value) = match string.iter().position(|byte| *byte == b'=') {
            Some(at) => (&string[..at], &string[at + 1..]),
            None => (&string[..], &[][..]),
        };
        if key.is_empty() || !key.iter().all(|byte| (0x20..=0x7E).contains(byte)) {
            continue;
        }
        let key = key
            .iter()
            .map(|byte| char::from(byte.to_ascii_lowercase()))
            .collect();
        pairs.entry(key).or_insert_with(|| value.to_vec());
    }
    Ok(Text { pairs })
}

impl Text {
    /// The value of `key`, whatever its case: empty for a key written
    /// without one; none for a key not there.
    #[must_use]
    pub fn value(&self, key: &str) -> Option<&[u8]> {
        self.pairs.get(&key.to_ascii_lowercase()).map(Vec::as_slice)
    }

    /// The value of `key` as text, a byte sequence that is no UTF-8 shown as
    /// U+FFFD.
    #[must_use]
    pub fn value_text(&self, key: &str) -> Option<String> {
        self.value(key)
            .map(|value| String::from_utf8_lossy(value).into_owned())
    }

    /// Whether `key` is there, with a value or without.
    #[must_use]
    pub fn contains(&self, key: &str) -> bool {
        self.value(key).is_some()
    }

    /// Its keys, in lower case and in order.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.pairs.keys().map(String::as_str)
    }

    /// Whether it has no pair.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{LONGEST, Oversized, read};

    /// `strings` as a record's strings.
    fn strings(strings: &[&[u8]]) -> Vec<Vec<u8>> {
        strings.iter().map(|string| string.to_vec()).collect()
    }

    #[test]
    fn a_scanner_s_pairs_are_read_by_their_keys() {
        let text = read(&strings(&[
            b"txtvers=1",
            b"rs=eSCL",
            b"vers=2.63",
            b"ty=Canon LiDE 400",
            b"cs=color,grayscale",
            b"is=platen",
            b"pdl=application/pdf,image/jpeg",
            b"UUID=00000000-0000-1000-8000-0018fe000001",
        ]))
        .expect("a record");
        assert_eq!(text.value_text("rs").as_deref(), Some("eSCL"));
        assert_eq!(text.value_text("ty").as_deref(), Some("Canon LiDE 400"));
        assert_eq!(
            text.value_text("uuid").as_deref(),
            Some("00000000-0000-1000-8000-0018fe000001"),
            "a key read whatever its case"
        );
        assert_eq!(text.value("PDL"), Some(&b"application/pdf,image/jpeg"[..]));
        assert!(text.contains("Is"));
        assert!(!text.contains("duplex"));
        assert_eq!(text.value_text("duplex"), None);
        assert_eq!(
            text.keys().collect::<Vec<_>>(),
            ["cs", "is", "pdl", "rs", "txtvers", "ty", "uuid", "vers"]
        );
    }

    #[test]
    fn the_first_of_a_key_counts_whatever_its_case() {
        let text = read(&strings(&[b"Rs=first", b"rS=second", b"rs"])).expect("a record");
        assert_eq!(text.value("rs"), Some(&b"first"[..]));
        assert_eq!(text.keys().count(), 1);
    }

    #[test]
    fn a_key_without_a_value_is_there_with_an_empty_one() {
        let text = read(&strings(&[b"duplex", b"empty=", b"equals=a=b"])).expect("a record");
        assert_eq!(text.value("duplex"), Some(&b""[..]));
        assert_eq!(text.value("empty"), Some(&b""[..]));
        assert_eq!(
            text.value("equals"),
            Some(&b"a=b"[..]),
            "the first = splits"
        );
        assert!(text.contains("duplex"));
    }

    #[test]
    fn a_string_without_a_printable_key_is_skipped() {
        let text = read(&strings(&[
            b"",
            b"=value",
            b"k\x01y=1",
            b"k\xC3\xA9y=2",
            b"ok=\xFF",
        ]))
        .expect("a record");
        assert_eq!(text.keys().collect::<Vec<_>>(), ["ok"]);
        assert_eq!(text.value_text("ok").as_deref(), Some("\u{FFFD}"));
        assert!(read(&[]).expect("no strings").is_empty());
        assert!(!text.is_empty());
    }

    #[test]
    fn a_record_longer_than_1300_bytes_is_refused() {
        // Five strings of 255 bytes and one of 19, each after its length
        // byte: 1,300.
        let mut longest = vec![vec![b'x'; 255]; 5];
        longest.push(vec![b'y'; 19]);
        assert!(read(&longest).is_ok());
        let mut longer = longest;
        longer.push(Vec::new());
        assert_eq!(
            read(&longer),
            Err(Oversized {
                length: LONGEST + 1
            })
        );
        assert_eq!(
            Oversized { length: 1_301 }.to_string(),
            "a TXT record of 1301 bytes, more than the 1,300 kept"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_strings_are_read_into_lower_case_printable_keys(
            strings in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..40), 0..20),
        ) {
            if let Ok(text) = read(&strings) {
                for key in text.keys() {
                    prop_assert!(!key.is_empty());
                    prop_assert!(key.bytes().all(|byte| (0x20..=0x7E).contains(&byte) && byte != b'='));
                    prop_assert!(!key.bytes().any(|byte| byte.is_ascii_uppercase()));
                }
            }
        }
    }
}
