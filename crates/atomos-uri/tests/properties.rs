// SPDX-License-Identifier: MIT OR Apache-2.0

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

use atomos_uri::file::{self, Host};
use atomos_uri::form::{self, Field, Limits};
use atomos_uri::percent::{self, Bare};
use atomos_uri::{Authority, Parameters, Query, Reference, Written};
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
            // Each host as the reader writes it back: a name whose last
            // label is no number, an IPv4 address, an IPv6 address as RFC
            // 5952 writes it, or none; a port without leading zeros.
            "(([a-z0-9:]|%41){0,3}@)?(([a-z0-9_-]{1,3}\\.){0,2}[a-z_][a-z0-9_-]{0,3}|192\\.0\\.2\\.[1-9]|\\[::[1-9a-f][0-9a-f]{0,3}\\]|)(:[1-9][0-9]{0,3})?",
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
            // A path that begins with `//` would read as an authority.
            if text.starts_with("//") {
                text.insert_str(0, "/.");
            }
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

    // Requirement: a relative path resolved against a base with an
    // authority is the base's directory, the reference's segments after
    // it, each `.` dropped and each `..` taking the segment before it
    // away. Technique: property, bases of plain segments and references of
    // segments, `.` and `..`. Oracle: model, RFC 3986 sections 5.2.3 and
    // 5.2.4 computed on a list of segments.
    #[test]
    fn a_relative_path_resolves_as_a_model_on_segments_does(
        base in proptest::collection::vec("[a-z]{1,3}", 1..5),
        reference in proptest::collection::vec(prop::sample::select(&["a", "bc", ".", ".."][..]), 1..7),
    ) {
        let base_text = format!("http://h/{}?q", base.join("/"));
        let reference_text = reference.join("/");
        let (Ok(base_read), Ok(reference_read)) =
            (Reference::read(&base_text), Reference::read(&reference_text))
        else {
            prop_assert!(false, "{base_text} {reference_text}");
            return Ok(());
        };
        let target = base_read.resolve(&reference_read).map(|target| target.path().to_owned());
        prop_assert_eq!(target, Some(model_resolved(&base, &reference)), "{} against {}", reference_text, base_text);
    }
}

/// The path RFC 3986 section 5.2 makes of the relative path `reference`
/// against the base path of `base`'s segments: the merge (5.2.3) keeps all
/// but the base's last segment, and the removal of dot segments (5.2.4)
/// drops each `.` and takes the segment before away for each `..`; a
/// trailing `.` or `..` leaves the path ending in `/`.
fn model_resolved(base: &[String], reference: &[&str]) -> String {
    let mut kept: Vec<&str> = base
        .split_last()
        .map_or(&[][..], |(_, directory)| directory)
        .iter()
        .map(String::as_str)
        .collect();
    let mut directory = false;
    for segment in reference {
        directory = matches!(*segment, "." | "..");
        match *segment {
            "." => {}
            ".." => {
                kept.pop();
            }
            plain => kept.push(plain),
        }
    }
    let ending = if directory && !kept.is_empty() {
        "/"
    } else {
        ""
    };
    format!("/{}{ending}", kept.join("/"))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    // Requirement: a normalised reference is its own normal form, and a
    // path whose unreserved characters are all escaped, in either case,
    // has the same normal form as the path written plainly. Technique:
    // property, paths of unreserved characters, no segment a dot segment.
    // Oracle: relation, idempotence and RFC 3986 section 6.2.2's
    // equivalence.
    #[test]
    fn a_normal_form_is_one_for_every_spelling(
        segments in proptest::collection::vec("[a-zA-Z0-9_~-][a-zA-Z0-9._~-]{0,4}", 0..5),
        upper in any::<bool>(),
    ) {
        let escaped: Vec<String> = segments
            .iter()
            .map(|segment| {
                segment
                    .bytes()
                    .map(|byte| if upper { format!("%{byte:02X}") } else { format!("%{byte:02x}") })
                    .collect()
            })
            .collect();
        let plain = Reference::read(&format!("HTTP://H/{}", segments.join("/")));
        let escaped = Reference::read(&format!("http://h/{}", escaped.join("/")));
        prop_assert!(plain.is_ok() && escaped.is_ok(), "{plain:?} {escaped:?}");
        let (Ok(plain), Ok(escaped)) = (plain, escaped) else {
            return Ok(());
        };
        let normal = plain.normalised(Parameters::Kept);
        let respelt = escaped.normalised(Parameters::Kept);
        prop_assert_eq!(respelt.as_ref(), normal.as_ref());
        let Ok(normal) = normal else {
            return Err(TestCaseError::fail("a path of unreserved characters normalises"));
        };
        let again = normal.normalised(Parameters::Kept);
        prop_assert_eq!(again.as_ref(), Ok(&normal));
    }

    // Requirement: a reference shown holds no byte of its user information
    // or its query. Technique: property, references with both. Oracle:
    // relation, the shown text against the parts.
    #[test]
    fn a_shown_reference_holds_no_user_information_or_query(
        userinfo in "[A-Z]{3,8}",
        query in "[A-Z]{3,8}",
        path in "(/[a-z]{0,4}){0,3}",
    ) {
        let text = format!("https://{userinfo}@h{path}?{query}");
        let read = Reference::read(&text);
        prop_assert!(read.is_ok(), "{text:?}");
        let shown = read.as_ref().map_or_else(|_| String::new(), Reference::said);
        prop_assert!(!shown.contains(&userinfo) && !shown.contains(&query), "{shown:?}");
        prop_assert_eq!(shown, format!("https://h{path}"));
    }

    /// Verifies: REQ-FORMAT-290. Technique: property, addresses with a
    /// user and a password drawn of RFC 3986's general delimiters and of
    /// digits alone, a token in the query and a fragment, read or refused
    /// as the delimiters fall. Oracle: relation, the shown form against
    /// the parts: no three characters of a secret in it, and not even the
    /// scheme named, as the text holds an `@`.
    #[test]
    fn a_written_address_shows_no_three_characters_of_its_secrets(
        (user, password, token, fragment, path) in secrets(),
    ) {
        let text = format!(
            "https://{user}:{password}@telemetry.example.com:4318{path}?token={token}#{fragment}"
        );
        let shown = Written::read(text.as_str()).to_string();
        for secret in [&user, &password, &token, &fragment] {
            prop_assert!(three_of(secret).all(|three| !shown.contains(three)), "{text:?}: {shown:?}");
        }
        prop_assert!(!shown.contains("https"), "{text:?}: {shown:?}");
        prop_assert_eq!(format!("{:?}", Written::read(text.as_str())), shown);
    }

    // Requirement: any names and values written as a query read back as
    // themselves. Technique: property, any text. Oracle: relation, the
    // round trip.
    #[test]
    fn any_query_written_reads_back_as_itself(
        pairs in proptest::collection::vec((any::<String>(), any::<String>()), 0..6),
    ) {
        let mut query = Query::default();
        for (name, value) in &pairs {
            query.push(name.clone(), value.clone());
        }
        // A pair with an empty name and value is written `=`, never empty.
        prop_assert_eq!(Query::read(&query.to_string()), Ok(query));
    }

    // Requirement: no text makes the authority's reader panic, and what
    // reads is written as what reads as itself. Technique: property, any
    // text. Oracle: relation, the round trip.
    #[test]
    fn any_authority_read_is_written_as_what_reads_as_itself(text in any::<String>()) {
        if let Ok(read) = Authority::read(&text) {
            prop_assert_eq!(Authority::read(&read.to_string()), Ok(read));
        }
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

/// A user, a password, a token and a fragment, each of RFC 3986's general
/// delimiters and capital letters, or of digits alone, and a path. No three
/// characters of them are words of the shown form, which writes in small
/// letters, and its numbers -- 65535, a byte's place below 777 -- hold no
/// three of the digits 7, 8 and 9 in a row, of which the digits are drawn.
fn secrets() -> impl Strategy<Value = (String, String, String, String, String)> {
    let secret = || prop_oneof!["[A-Z:/?#\\[\\]@]{3,12}", "[7-9]{3,8}"];
    (
        secret(),
        secret(),
        "[A-Z7-9]{3,12}",
        "[A-Z7-9]{3,12}",
        "(/[a-z]{1,4}){0,2}",
    )
}

/// Every three characters in a row of `secret`.
fn three_of(secret: &str) -> impl Iterator<Item = &str> {
    (0..secret.len().saturating_sub(2)).map(move |at| &secret[at..at + 3])
}
