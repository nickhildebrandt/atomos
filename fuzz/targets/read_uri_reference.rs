// SPDX-License-Identifier: Apache-2.0

//! A URI reference as atomos-uri's one reader reads it (RFC 3986 section
//! 4.1) -- a `Location` a server answers with, an address a configuration
//! names (§7: every parser boundary): read or refused at a byte inside the
//! text; what reads written as text that reads as the same reference and
//! is written the same again; resolved against a base, a URI that reads as
//! itself; normalised, its own normal form. The same text read as an
//! authority alone (a `host:port` a configuration names, a request's
//! `Host`) and as a query: refused inside the text, or written as what
//! reads as itself. The same text as a person wrote it ([`Written`]):
//! shown quoting nothing of it where it holds an `@`, and every refusal
//! said without its text. Among its seeds, a password cut at its `#`
//! and read as a port (`credentials-cut`), and one cut at its `/` and
//! read as a port without a fault (`credentials-as-port`).
//!
//! The text is the input; the base is the first example base of RFC 3986
//! section 5.4.
//!
//! Checksums: none.

use atomos_uri::{Authority, Fault, Parameters, Query, Reference, Written};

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
    // Shown as written: where the text holds an `@`, before which a user
    // and a password may stand whatever the reader took them for, no part
    // of it is quoted; a refusal says no text of it.
    let written = Written::read(text);
    let shown = written.to_string();
    let refusal = written.refusal().map(|refusal| refusal.to_string());
    assert!(
        !text.contains('@')
            || shown.starts_with("an address ")
            || refusal.is_some_and(|refusal| shown.starts_with(&refusal)),
        "{text:?} shown as {shown:?}"
    );
    let read = match Reference::read(text) {
        Ok(read) => read,
        Err(error) => {
            assert!(error.offset <= text.len(), "{text:?}: {error}");
            // Said without the text a host, a port or a literal holds.
            let unquoted = error.unquoted().to_string();
            let quoted = match &error.fault {
                Fault::Port(text)
                | Fault::Numeric(text)
                | Fault::Unbracketed(text)
                | Fault::Literal(text) => Some(format!("\"{text}\"")),
                _ => None,
            };
            assert!(
                quoted.is_none_or(|quoted| !unquoted.contains(&quoted)),
                "{text:?}: {unquoted}"
            );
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
