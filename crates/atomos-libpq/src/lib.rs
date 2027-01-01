// SPDX-License-Identifier: Apache-2.0

//! libpq, PostgreSQL's client library, through atomos's own binding
//! (decision 0422; D-20261227-1953-5): the one crate that links it, and the
//! connection `atomos-db` gives Diesel over it (D-20261223-0140: Diesel on
//! Debian's libpq, no client of atomos's own).
//!
//! Every item names the libpq function it reaches, as `libpq-fe.h` of
//! PostgreSQL 17 declares it, and its section of PostgreSQL 17's
//! documentation, "libpq -- C Library" (chapter 32), where its behaviour is
//! defined: a [`Connection`] started without blocking and carried on as its
//! socket allows, under a deadline (section 32.1), commands sent and their
//! [`Answer`]s read (section 32.3), the fields of an error or a notice as a
//! [`Diagnostic`], and a connection string read by libpq's own parser
//! ([`read_conninfo`]).
//!
//! The binding is shaped like the library, not like atomos's use of it:
//! which parameters a connection takes, how long a start may wait, what a
//! notice becomes, is `atomos-db`'s. Two things are the binding's own
//! (decision 0422 section 5): every notice -- of the server, or of libpq --
//! is handed to the receiver the connection was started with and never
//! printed, since the receiver is registered before the start reads a byte
//! and every result the connection answers carries it; and a value is read
//! only inside its result, so that no index reaches libpq's own refusal.
//!
//! A connection string is read by libpq's own parser, and a result is read
//! only inside its rows and columns -- here one made apart from a
//! connection, as a test makes one:
//!
//! ```
//! use atomos_libpq::{Answer, Column, Status, read_conninfo};
//!
//! let given = read_conninfo("host=/run/postgresql dbname=items connect_timeout=5")?;
//! assert!(given.contains(&("dbname".to_owned(), "items".to_owned())));
//! let column = Column { name: "next".to_owned(), kind: 20, binary: true };
//! let answer = Answer::made(Status::TuplesOk, &[column], &[vec![Some(&8_i64.to_be_bytes()[..])]])?;
//! assert_eq!(answer.value(0, 0), Some(Some(&8_i64.to_be_bytes()[..])));
//! assert_eq!(answer.value(1, 0), None);
//! # Ok::<(), atomos_libpq::Error>(())
//! ```
//!
//! Only `raw` says `unsafe` (CONTRIBUTING §3, the table of binding crates):
//! its declarations generated from libpq's headers, its owners of
//! `PGconn`, `PGresult` and `PQconninfoOption` generated from
//! `handles.list`, and the preconditions PQ-1 to PQ-10 every call rests on.

#![deny(unsafe_code)]

mod answer;
mod connection;
mod diagnostic;
mod error;
mod raw;

pub use answer::{Answer, Column, Status};
pub use connection::{Connection, State, Transaction, read_conninfo};
pub use diagnostic::Diagnostic;
pub use error::Error;

/// The release of libpq the binding is generated from, as `PQlibVersion()`
/// answers one: a libpq older than it is refused.
pub(crate) const RELEASE: i32 = raw::RELEASE;

#[cfg(test)]
mod tests {
    /// Verifies: REQ-DATABASE-200. Technique: a worked example, the one pin.
    /// Oracle: `atomos-sysroot`'s own answer of its component libpq
    /// (`atomos_sysroot::identified`, what `cargo xtask build binding` names
    /// the headers by): the binding is generated from the sysroot's headers of
    /// the release its pin names, under the pin whose SHA-256 atomos-sysroot
    /// computes, so a pin that moves fails here until the binding is
    /// generated again; and no link attribute is in it, as the build script
    /// is the one way the library is linked.
    #[test]
    fn the_binding_names_the_sysroot_s_pin_it_is_generated_from() {
        let pins = atomos_sysroot::components().expect("every pin reads");
        let answer = atomos_sysroot::identified(std::path::Path::new("/"), &pins);
        let words: Vec<&str> = answer
            .lines()
            .find_map(|line| line.strip_prefix("component libpq "))
            .expect("the sysroot pins libpq")
            .split(' ')
            .collect();
        let [release, digest] = words[..] else {
            panic!("a release and a digest: {words:?}");
        };
        assert!(release.starts_with("17."), "{release}");
        let generated = include_str!("raw/ffi.rs");
        assert!(
            generated.contains(&format!(
                "\n// libpq {release}, usr/include/postgresql\n// {digest}\n"
            )),
            "the binding's header names another release or pin than {release} {digest}"
        );
        assert!(!generated.contains("#[link("), "a link attribute in ffi.rs");
    }
}
