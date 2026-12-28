// SPDX-License-Identifier: Apache-2.0

//! The reader and the codecs over generated input. A reference that reads
//! is written back as itself and reads as the same reference again, and
//! whatever is resolved against a base is a URI without dot segments;
//! whatever is percent-encoded or written as a `file` URI reads back as
//! itself, whatever set leaves its bytes bare; whatever fields are written
//! as a form reads back as those fields; every refusal names the byte it
//! stands at; and no text makes a reader panic.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use atomos_uri::Reference;
use atomos_uri::file::{self, Host};
use atomos_uri::form::{self, Field, Limits};
use atomos_uri::percent::{self, Bare};
use proptest::prelude::*;

/// A segment of a path, of the characters a path's segment takes and
/// escapes, a `:` never among them so that a relative reference's first
/// segment reads as one.
const SEGMENT: &str = "([a-zA-Z0-9._~!$&'()*+,;=@-]|%[0-9A-Fa-f]{2}){0,5}";

/// A reference built from the grammar's parts, each present or not: a
/// scheme, an authority, a path, a query and a fragment.
fn built() -> impl Strategy<Value = String> {
    (
        proptest::option::of("[a-zA-Z][a-zA-Z0-9+.-]{0,4}"),
        proptest::option::of(
            "(([a-z0-9:]|%41){0,3}@)?([a-z0-9.-]{0,6}|\\[::[0-9a-f]{1,4}\\]|\\[v7\\.[a-z:]{1,3}\\])(:[0-9]{0,4})?",
        ),
        proptest::collection::vec(SEGMENT, 0..5),
        proptest::option::of("([a-z0-9/?:@]|%2F){0,6}"),
        proptest::option::of("([a-z0-9/?:@]|%2F){0,6}"),
    )
        .prop_map(|(scheme, authority, segments, query, fragment)| {
            let mut text = scheme.map_or_default(|scheme| format!("{scheme}:"));
            let path = segments.join("/");
            match authority {
                Some(authority) => {
                    text.push_str("//");
                    text.push_str(&authority);
                    text.push('/');
                }
                // A path that begins with `//` would read as an authority.
                None if path.starts_with("//") => text.push_str("/."),
                None => {}
            }
            text.push_str(&path);
            if let Some(query) = query {
                text.push('?');
                text.push_str(&query);
            }
            if let Some(fragment) = fragment {
                text.push('#');
                text.push_str(&fragment);
            }
            text
        })
}

/// A relative reference of dot segments and others, perhaps rooted.
fn dotted() -> impl Strategy<Value = String> {
    (
        "/?",
        proptest::collection::vec("(\\.|\\.\\.|g|%2E|;x|)", 0..8),
        proptest::option::of("[a-z./]{0,4}"),
    )
        .prop_map(|(root, segments, query)| {
            let mut text = format!("{root}{}", segments.join("/"));
            if let Some(query) = query {
                text.push('?');
                text.push_str(&query);
            }
            text
        })
}

/// Whether `path` holds a dot segment, past the `/.` a path that would
/// read as an authority keeps.
fn dotted_path(path: &str) -> bool {
    path.strip_prefix("/.")
        .filter(|rest| rest.starts_with("//"))
        .unwrap_or(path)
        .split('/')
        .any(|segment| segment == "." || segment == "..")
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    // Requirement: a reference built by the grammar reads, and is written
    // back as its text with its scheme in lower case. Technique: property,
    // any combination of the components present. Oracle: relation, the
    // round trip.
    #[test]
    fn a_reference_built_by_the_grammar_reads_and_is_written_back(text in built()) {
        let read = Reference::read(&text);
        prop_assert!(read.is_ok(), "{text:?}: {read:?}");
        let written = read.map_or_default(|read| read.to_string());
        let lowered = match text.split_once(':') {
            Some((scheme, rest)) if !scheme.contains(['/', '?', '#']) => {
                format!("{}:{rest}", scheme.to_ascii_lowercase())
            }
            _ => text.clone(),
        };
        prop_assert_eq!(written, lowered);
    }

    // Requirement: no text makes the reader panic, and whatever reads,
    // written, reads as the same reference and is written the same again.
    // Technique: property, any text. Oracle: relation, the round trip.
    #[test]
    fn any_text_read_is_written_as_what_reads_as_itself(text in any::<String>()) {
        if let Ok(read) = Reference::read(&text) {
            let written = read.to_string();
            let again = Reference::read(&written);
            prop_assert_eq!(again.as_ref(), Ok(&read));
            prop_assert_eq!(again.map(|again| again.to_string()), Ok(written));
        }
    }

    // Requirement: a relative reference resolved against a base is a URI
    // of the base's scheme, without dot segments, that reads as itself.
    // Technique: property, references of dot segments against bases with
    // and without an authority and a rooted path. Oracle: relation, RFC
    // 3986 section 5.2's target is absolute and its path's dot segments
    // removed.
    #[test]
    fn a_reference_resolved_is_a_uri_without_dot_segments(
        base in prop::sample::select(&["http://a/b/c/d;p?q", "http://h", "s:/x/y", "s:x"][..]),
        reference in dotted(),
    ) {
        let base = Reference::read(base);
        let reference = Reference::read(&reference);
        prop_assert!(base.is_ok() && reference.is_ok(), "{base:?} {reference:?}");
        let (Ok(base), Ok(reference)) = (base, reference) else {
            return Ok(());
        };
        let target = base.resolve(&reference);
        prop_assert!(target.is_some(), "a base with a scheme resolves");
        let Some(target) = target else {
            return Ok(());
        };
        prop_assert_eq!(target.scheme(), base.scheme());
        prop_assert!(!dotted_path(target.path()), "{target}");
        prop_assert_eq!(Reference::read(&target.to_string()), Ok(target));
    }
}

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

/// Room for every form the properties write.
const FORM_ROOM: Limits = Limits {
    fields: 64,
    name: 256,
    value: 256,
};

/// The form `fields` are written as, as a browser writes one: each name
/// and value percent-encoded over the unreserved characters, a space as
/// `+`.
fn form_written(fields: &[Field]) -> String {
    let encoded =
        |text: &str| percent::write(text.as_bytes(), percent::UNRESERVED).replace("%20", "+");
    fields
        .iter()
        .map(|field| format!("{}={}", encoded(&field.name), encoded(&field.value)))
        .collect::<Vec<String>>()
        .join("&")
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-FORMAT-271. Technique: property, any fields written
    /// as a browser writes them. Oracle: relation, the fields read are
    /// the fields written.
    #[test]
    fn any_fields_written_as_a_form_read_back_as_themselves(
        fields in proptest::collection::vec(("[^\\u{0}]{1,12}", "[^\\u{0}]{0,12}"), 0..8),
    ) {
        let fields: Vec<Field> = fields
            .into_iter()
            .map(|(name, value)| Field { name, value })
            .collect();
        prop_assert_eq!(form::read(form_written(&fields).as_bytes(), &FORM_ROOM), Ok(fields));
    }

    /// Verifies: REQ-FORMAT-272. Technique: property, any bytes and any
    /// bytes of a form's own characters. Oracle: invariant, read or
    /// refused at a byte of the input that is the refusal's, never a
    /// panic.
    #[test]
    fn any_bytes_are_a_form_or_refused_at_the_byte_that_fails(
        bytes in proptest::collection::vec(any::<u8>(), 0..64),
        text in proptest::collection::vec(
            proptest::sample::select(b"a=&+;%09AFafu\0\xff".to_vec()),
            0..40,
        ),
    ) {
        for input in [bytes, text] {
            match form::read(&input, &FORM_ROOM) {
                Ok(fields) => prop_assert!(fields.iter().all(|field| !field.name.is_empty())),
                Err(form::Error::Escape { offset }) => prop_assert_eq!(input.get(offset), Some(&b'%')),
                Err(form::Error::Semicolon { offset }) => prop_assert_eq!(input.get(offset), Some(&b';')),
                Err(form::Error::Zero { offset }) => {
                    prop_assert!(matches!(input.get(offset), Some(&0 | &b'%')));
                }
                Err(form::Error::Unnamed { offset } | form::Error::Utf8 { offset }) => {
                    prop_assert!(offset <= input.len());
                }
                Err(
                    form::Error::Fields { most }
                    | form::Error::Name { most, .. }
                    | form::Error::Value { most, .. },
                ) => prop_assert!(input.len() > most),
            }
        }
    }
}
