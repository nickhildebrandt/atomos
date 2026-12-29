// SPDX-License-Identifier: Apache-2.0

//! A URI reference as atomos-uri's one reader reads it (RFC 3986 section
//! 4.1) -- a `Location` a server answers with, an address a configuration
//! names (§7: every parser boundary): read or refused at a byte inside the
//! text; what reads written as text that reads as the same reference and
//! is written the same again; resolved against a base, a URI that reads as
//! itself; normalised, its own normal form. The same text read as an
//! authority alone (a `host:port` a configuration names, a request's
//! `Host`) and as a query: refused inside the text, or written as what
//! reads as itself.
//!
//! The text is the input; the base is the first example base of RFC 3986
//! section 5.4.
//!
//! Checksums: none.

use atomos_uri::{Authority, Parameters, Query, Reference};

/// One run: the text read, written, read again and resolved.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match Authority::read(text) {
        Ok(authority) => assert_eq!(
            Authority::read(&authority.to_string()).as_ref(),
            Ok(&authority),
            "{text:?} as an authority"
        ),
        Err(error) => assert!(error.offset <= text.len(), "{text:?}: {error}"),
    }
    match Query::read(text) {
        Ok(query) => assert_eq!(
            Query::read(&query.to_string()).as_ref(),
            Ok(&query),
            "{text:?} as a query"
        ),
        Err(error) => assert!(error.offset <= text.len(), "{text:?}: {error}"),
    }
    let read = match Reference::read(text) {
        Ok(read) => read,
        Err(error) => {
            assert!(error.offset <= text.len(), "{text:?}: {error}");
            return;
        }
    };
    // Round trip: what reads writes a text that reads as the same
    // reference, written the same again.
    let written = read.to_string();
    let again = Reference::read(&written)
        .unwrap_or_else(|error| panic!("{text:?} written as {written:?}: {error}"));
    assert_eq!(again, read, "{text:?} written as {written:?}");
    assert_eq!(again.to_string(), written, "{text:?}");
    // Normalised: its own normal form, which reads as itself.
    if let Ok(normal) = read.normalised(Parameters::Refused) {
        assert_eq!(
            normal.normalised(Parameters::Refused).as_ref(),
            Ok(&normal),
            "{text:?} normalised as {normal}"
        );
        assert_eq!(
            Reference::read(&normal.to_string()).as_ref(),
            Ok(&normal),
            "{text:?} normalised as {normal}"
        );
    }
    let Ok(base) = Reference::read("http://a/b/c/d;p?q") else {
        panic!("the base reads");
    };
    let Some(target) = base.resolve(&read) else {
        panic!("a base with a scheme resolves {text:?}");
    };
    assert!(target.scheme().is_some(), "{text:?} resolved as {target}");
    assert_eq!(
        Reference::read(&target.to_string()).as_ref(),
        Ok(&target),
        "{text:?} resolved as {target}"
    );
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
