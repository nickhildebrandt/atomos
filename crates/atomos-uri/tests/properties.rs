// SPDX-License-Identifier: Apache-2.0

//! The reader over generated input: whatever reads is written back as
//! itself and reads as the same reference again; no text makes it panic;
//! and whatever is resolved against a base is a URI without dot segments.

use atomos_uri::Reference;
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
