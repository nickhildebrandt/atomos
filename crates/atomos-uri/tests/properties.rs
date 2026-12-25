// SPDX-License-Identifier: Apache-2.0

//! The codecs over generated input: whatever is written reads back as
//! itself, whatever set leaves its bytes bare; every refusal names the
//! byte it stands at; and no text makes a reader panic.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use atomos_uri::file::{self, Host};
use atomos_uri::percent::{self, Bare};
use proptest::prelude::*;

/// A set of bytes left bare: any ASCII bytes but `%`.
fn bare() -> impl Strategy<Value = Bare> {
    proptest::collection::vec(0_u8..0x80, 0..40).prop_map(|bytes| {
        let bytes: Vec<u8> = bytes.into_iter().filter(|byte| *byte != b'%').collect();
        Bare::NONE.with(&bytes)
    })
}

/// A byte that is no hexadecimal digit.
fn no_digit() -> impl Strategy<Value = u8> {
    any::<u8>().prop_filter("no hexadecimal digit", |byte| !byte.is_ascii_hexdigit())
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-FORMAT-244, REQ-FORMAT-245. Technique: property,
    /// any bytes over any set. Oracle: relation, the round trip.
    #[test]
    fn any_bytes_written_over_any_set_read_back_as_themselves(
        bytes in proptest::collection::vec(any::<u8>(), 0..200),
        bare in bare(),
    ) {
        let written = percent::write(&bytes, bare);
        prop_assert!(written.bytes().all(|byte| bare.contains(byte)
            || byte == b'%'
            || byte.is_ascii_digit()
            || (b'A'..=b'F').contains(&byte)));
        prop_assert_eq!(percent::read(written.as_bytes()), Ok(bytes));
    }

    /// Verifies: REQ-FORMAT-244. Technique: property, a malformed escape
    /// after any well-formed text. Oracle: invariant, the offset is where
    /// the `%` was put.
    #[test]
    fn a_malformed_escape_is_refused_at_the_byte_it_stands(
        before in proptest::collection::vec(any::<u8>(), 0..60),
        digits in 0_usize..2,
        wrong in no_digit(),
        after in proptest::collection::vec(any::<u8>(), 0..20),
    ) {
        let mut text = percent::write(&before, percent::UNRESERVED).into_bytes();
        let offset = text.len();
        text.push(b'%');
        text.extend(std::iter::repeat_n(b'7', digits));
        text.push(wrong);
        text.extend(after);
        prop_assert_eq!(percent::read(&text), Err(percent::Error { offset }));
        // Cut where the digits would be, the escape is refused alike.
        prop_assert_eq!(percent::read(&text[..offset + 1 + digits]), Err(percent::Error { offset }));
    }

    /// Verifies: REQ-FORMAT-246, REQ-FORMAT-248. Technique: property, any
    /// absolute path without a zero byte. Oracle: relation, the round
    /// trip.
    #[test]
    fn any_path_written_as_a_file_uri_reads_back_as_itself(
        bytes in proptest::collection::vec(1_u8..=u8::MAX, 0..120),
    ) {
        let mut path = vec![b'/'];
        path.extend(bytes);
        let path = Path::new(OsStr::from_bytes(&path));
        let read = file::read(&file::write(path).expect("an absolute path"));
        prop_assert_eq!(read.as_ref().map(|uri| uri.path.as_path()), Ok(path));
        prop_assert_eq!(read.map(|uri| uri.host), Ok(Host::Local));
    }

    /// Verifies: REQ-FORMAT-246. Technique: property, any path that does
    /// not begin with `/`. Oracle: specification, RFC 8089's grammar,
    /// whose path is absolute, and GLib's `g_filename_to_uri`, which
    /// refuses a relative one.
    #[test]
    fn any_relative_path_has_no_file_uri(
        bytes in proptest::collection::vec(any::<u8>(), 0..60),
    ) {
        prop_assume!(bytes.first() != Some(&b'/'));
        prop_assert_eq!(
            file::write(Path::new(OsStr::from_bytes(&bytes))),
            Err(file::NotAbsolute)
        );
    }

    /// Verifies: REQ-FORMAT-247. Technique: property, an escaped slash or
    /// zero byte after any path. Oracle: invariant, the offset is where
    /// the escape was put.
    #[test]
    fn an_escaped_slash_or_zero_is_refused_at_its_escape(
        bytes in proptest::collection::vec(1_u8..=u8::MAX, 0..60),
        escape in prop::sample::select(vec!["%2F", "%2f", "%00"]),
    ) {
        let mut path = vec![b'/'];
        path.extend(bytes);
        let mut text = file::write(Path::new(OsStr::from_bytes(&path))).expect("an absolute path");
        let offset = text.len();
        text.push_str(escape);
        let expected = if escape == "%00" {
            file::Error::Zero { offset }
        } else {
            file::Error::Slash { offset }
        };
        prop_assert_eq!(file::read(&text), Err(expected));
    }

    /// Verifies: REQ-FORMAT-247, REQ-FORMAT-248. Technique: property, any
    /// text and any text after `file:`. Oracle: invariant, read or
    /// refused, never a panic, and a path read is absolute.
    #[test]
    fn any_text_is_a_file_uri_with_an_absolute_path_or_refused(
        text in any::<String>(),
        tail in "[/a-z%0-9A-F.:@\\[\\]?#]{0,30}",
    ) {
        for text in [text, format!("file:{tail}"), format!("file://{tail}")] {
            if let Ok(uri) = file::read(&text) {
                prop_assert!(uri.path.as_os_str().as_bytes().starts_with(b"/"));
                prop_assert!(!uri.path.as_os_str().as_bytes().contains(&0));
            }
        }
    }
}
