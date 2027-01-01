// SPDX-License-Identifier: Apache-2.0

//! The one reader of the machine's revocation list (decision 0415): whether
//! a certificate a program verifies is revoked, asked by one call that
//! answers with one typed verdict.
//!
//! A machine holds two parts, each from its own authority and each verified
//! before it reaches this crate:
//!
//! - **the list** ([`list`]), one file: Mozilla's CRLite filters -- every
//!   revocation of every Certificate Transparency-logged, unexpired server
//!   certificate of an issuer in Mozilla's root program, in Mozilla's own
//!   encoding ([`crlite`]) -- and OneCRL's revoked intermediates as two
//!   sorted tables of hashes, each part with its signed moment. The
//!   fetcher (04-revocationfetch) checks Mozilla's content signature and
//!   writes the list through [`list::write`]; every program reads it with
//!   [`list::List::read`] and asks it where it lies.
//! - **the register's standing** ([`standing`]): the SHA-256 of the
//!   `SubjectPublicKeyInfo` of every long-lived key the project's admission
//!   register holds admitted and unlocked (decision 0379) -- devices,
//!   issuing authorities, plane instances, services -- each with its
//!   subject's kind and role, and the one list of the leaf keys it holds
//!   locked, with the moment of the last register state that reached the
//!   machine. A table of standing, not of revocations: a key the register
//!   never admitted is refused too. The reader keeps what a table carried
//!   in by hand takes away apart from what it grants
//!   ([`standing::Standing::follow`]).
//!
//! - **the machine's source** ([`machine`]): the two parts as the machine
//!   keeps them in its files, read when a program makes its source and
//!   again at each event of their directories, beside the handshakes and
//!   never inside one, and asked by atomos-cryptography's check of every
//!   TLS handshake through its `Revocation` trait -- the cryptography crate
//!   holds the check, this crate the parts (the coordinator's ruling of
//!   2026-12-30).
//!
//! [`judge`] is the one call: a verified chain, described by the hashes
//! of its certificates ([`Chain`]), against both parts, answered by a
//! [`Verdict`](atomos_cryptography::tls::revocation::Verdict) -- revoked, by which source and as of which moment; not
//! revoked, as of which moment; or not known, and why. Nothing is asked
//! over the network, and nothing is hashed here: every digest is the
//! caller's, computed by atomos-cryptography over OpenSSL (decision 0261).
//! A list or a table that is late is said by whoever keeps it and never
//! enforced ("detect and warn", D-20261223-0423-2; 0379 item 8): what a
//! late list lists stays revoked.
//!
//! A program reads the list it finds and asks it of each chain it has
//! verified -- here an intermediate OneCRL lists:
//!
//! ```
//! use atomos_revocation::list::{self, Contents, List};
//! use atomos_cryptography::tls::revocation::{Certificate, Moment, Source, Verdict};
//! use atomos_revocation::{Anchor, Chain, Leaf, judge};
//!
//! let leaf = Certificate { subject_key: [1; 32], issuer_serial: [2; 32], subject_and_key: [3; 32] };
//! let intermediate =
//!     Certificate { subject_key: [4; 32], issuer_serial: [5; 32], subject_and_key: [6; 32] };
//! let bytes = list::write(&Contents {
//!     crlite_moment: Moment(1_000),
//!     onecrl_moment: Moment(2_000),
//!     issuer_serial: vec![intermediate.issuer_serial],
//!     subject_and_key: Vec::new(),
//!     filters: Vec::new(),
//! })?;
//! let list = List::read(bytes)?;
//!
//! let timestamps = [([7; 32], 1_500)];
//! let chain = Chain {
//!     anchor: Anchor::Public,
//!     leaf: Leaf::new([4; 32], [8; 32], &[9], &timestamps),
//!     certificates: &[leaf, intermediate],
//! };
//! assert_eq!(
//!     judge(Some(&list), None, &chain),
//!     Verdict::Revoked { source: Source::OneCrl, as_of: Moment(2_000) },
//! );
//! # Ok::<(), atomos_revocation::Unread>(())
//! ```

#![forbid(unsafe_code)]

mod bytes;
pub mod crlite;
pub mod list;
pub mod machine;
pub mod standing;
mod verdict;

pub use verdict::{Anchor, Chain, Leaf, judge};

/// Why bytes were not read as a list, a filter or a table: each refusal
/// with the byte it was refused at.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// A field reaches past the end.
    #[error("at byte {at}: {field} is cut short")]
    Short {
        /// Where the field begins.
        at: usize,
        /// The field.
        field: &'static str,
    },
    /// A count of items more than the bytes that remain could hold.
    #[error("at byte {at}: {count} counted of {field}, more than the bytes that remain hold")]
    Counted {
        /// Where the count lies.
        at: usize,
        /// What is counted.
        field: &'static str,
        /// The count.
        count: u64,
    },
    /// Bytes after the last field.
    #[error("at byte {at}: bytes after the end")]
    Trailing {
        /// Where the bytes after the end begin.
        at: usize,
    },
    /// Not a file of the format named.
    #[error("at byte 0: not {format}, whose first line is its name")]
    Name {
        /// The format's name.
        format: &'static str,
    },
    /// A filter of another encoding than Mozilla's.
    #[error(
        "at byte {at}: a CRLite filter of encoding {found}, where Mozilla's encoding 3 is read"
    )]
    Encoding {
        /// Where the encoding lies.
        at: usize,
        /// The encoding found.
        found: u8,
    },
    /// A filter's reserved byte other than nought.
    #[error("at byte {at}: the reserved byte is {found}, where nought is read")]
    Reserved {
        /// Where the byte lies.
        at: usize,
        /// The byte found.
        found: u8,
    },
    /// An issuer's key of a length other than a SHA-256's.
    #[error("at byte {at}: an issuer's key of {length} bytes, where a SHA-256 of 32 is read")]
    IssuerKey {
        /// Where the key's length lies.
        at: usize,
        /// The length found.
        length: u64,
    },
    /// Items of a sorted table out of order, or one twice.
    #[error("at byte {at}: {field} out of order: each follows the one before, once")]
    Order {
        /// Where the item lies.
        at: usize,
        /// The item.
        field: &'static str,
    },
    /// An item of a set given twice.
    #[error("at byte {at}: {field} twice")]
    Twice {
        /// Where the second lies.
        at: usize,
        /// The item.
        field: &'static str,
    },
    /// A block's inversion neither nought nor one.
    #[error("at byte {at}: the inversion is {found}, where nought or one is read")]
    Inversion {
        /// Where the byte lies.
        at: usize,
        /// The byte found.
        found: u8,
    },
    /// An exception longer than any serial.
    #[error("at byte {at}: an exception of {length} bytes, longer than any serial")]
    Serial {
        /// Where its length lies.
        at: usize,
        /// The length found.
        length: u64,
    },
    /// More approximate columns than a filter may hold.
    #[error("at byte {at}: {columns} approximate columns, more than a filter holds")]
    Columns {
        /// Where the count lies.
        at: usize,
        /// The count found.
        columns: usize,
    },
    /// More filters than a list may hold.
    #[error("at byte {at}: {count} filters, more than a list holds")]
    Filters {
        /// Where the count lies.
        at: usize,
        /// The count found.
        count: usize,
    },
    /// A list that would have its reader hold more than a list may: its
    /// filters times the issuers of all of them, and the exceptions of all
    /// their blocks.
    #[error("at byte {at}: {held} places and exceptions, more than a list may hold")]
    Held {
        /// Where the filters' count lies.
        at: usize,
        /// What the list would have its reader hold.
        held: u64,
    },
    /// A block asked in more columns than the filter holds.
    #[error(
        "at byte {at}: a block asked in {rank} approximate columns, where the filter holds {columns}"
    )]
    Rank {
        /// Where the block's key lies.
        at: usize,
        /// The block's rank.
        rank: usize,
        /// The filter's columns.
        columns: usize,
    },
    /// A block reaching further past the column it is asked in than one
    /// equation's window.
    #[error("at byte {at}: a block reaches more than one window past its column")]
    Reach {
        /// Where the block's key lies.
        at: usize,
    },
    /// A file longer than its format is read to.
    #[error("at byte {at}: {length} bytes, more than the {bound} {format} is read to")]
    Long {
        /// Where the bound is passed.
        at: usize,
        /// The file's length.
        length: usize,
        /// The bound.
        bound: usize,
        /// The format.
        format: &'static str,
    },
    /// A table of standing of no row and no locked key.
    #[error(
        "at byte {at}: a table of standing of no row and no locked key; a table is never shortened to nothing (decision 0379 item 9)"
    )]
    Nothing {
        /// Where the count lies.
        at: usize,
    },
    /// A read of the bytes where they lie that failed: the file's, as
    /// the system answered.
    #[error("at byte {at}: {field} could not be read: {kind}")]
    Failed {
        /// Where the read began.
        at: usize,
        /// The field read.
        field: &'static str,
        /// What the system answered.
        kind: std::io::ErrorKind,
    },
    /// A byte that names nothing the format knows.
    #[error("at byte {at}: {field} is {found}, which names nothing the format knows")]
    Unnamed {
        /// Where the byte lies.
        at: usize,
        /// What it is.
        field: &'static str,
        /// The byte found.
        found: u8,
    },
    /// A filter of the list that does not read.
    #[error("filter {index} of the list, at byte {at}: {unread}")]
    Filter {
        /// The filter's place among the list's filters, from nought.
        index: usize,
        /// Where its bytes begin in the list.
        at: usize,
        /// Why it does not read.
        unread: Box<Unread>,
    },
}

#[cfg(test)]
mod tests {
    use super::Unread;

    /// Verifies: REQ-REVOCATION-12. Technique: partition. Oracle:
    /// specification (a refusal names its fault and the byte it was found
    /// at, CONTRIBUTING §6).
    /// Every refusal says what departs and the byte it was found at.
    #[test]
    fn every_refusal_says_what_departs_and_where() {
        let field = "a field";
        let said = [
            (
                Unread::Short { at: 1, field },
                "at byte 1: a field is cut short",
            ),
            (
                Unread::Counted {
                    at: 2,
                    field,
                    count: 9,
                },
                "at byte 2: 9 counted of a field, more than the bytes that remain hold",
            ),
            (Unread::Trailing { at: 3 }, "at byte 3: bytes after the end"),
            (
                Unread::Name { format: "atomos-x" },
                "at byte 0: not atomos-x, whose first line is its name",
            ),
            (
                Unread::Encoding { at: 0, found: 4 },
                "at byte 0: a CRLite filter of encoding 4, where Mozilla's encoding 3 is read",
            ),
            (
                Unread::Reserved { at: 1, found: 7 },
                "at byte 1: the reserved byte is 7, where nought is read",
            ),
            (
                Unread::IssuerKey { at: 4, length: 31 },
                "at byte 4: an issuer's key of 31 bytes, where a SHA-256 of 32 is read",
            ),
            (
                Unread::Order { at: 5, field },
                "at byte 5: a field out of order: each follows the one before, once",
            ),
            (Unread::Twice { at: 6, field }, "at byte 6: a field twice"),
            (
                Unread::Inversion { at: 7, found: 2 },
                "at byte 7: the inversion is 2, where nought or one is read",
            ),
            (
                Unread::Serial { at: 8, length: 256 },
                "at byte 8: an exception of 256 bytes, longer than any serial",
            ),
            (
                Unread::Columns {
                    at: 9,
                    columns: 256,
                },
                "at byte 9: 256 approximate columns, more than a filter holds",
            ),
            (
                Unread::Held { at: 12, held: 9 },
                "at byte 12: 9 places and exceptions, more than a list may hold",
            ),
            (
                Unread::Rank {
                    at: 10,
                    rank: 2,
                    columns: 1,
                },
                "at byte 10: a block asked in 2 approximate columns, where the filter holds 1",
            ),
            (
                Unread::Reach { at: 11 },
                "at byte 11: a block reaches more than one window past its column",
            ),
            (
                Unread::Failed {
                    at: 12,
                    field,
                    kind: std::io::ErrorKind::UnexpectedEof,
                },
                "at byte 12: a field could not be read: unexpected end of file",
            ),
            (
                Unread::Long {
                    at: 12,
                    length: 13,
                    bound: 12,
                    format: "atomos-x",
                },
                "at byte 12: 13 bytes, more than the 12 atomos-x is read to",
            ),
            (
                Unread::Nothing { at: 14 },
                "at byte 14: a table of standing of no row and no locked key; a table is never shortened to nothing (decision 0379 item 9)",
            ),
            (
                Unread::Filter {
                    index: 1,
                    at: 15,
                    unread: Box::new(Unread::Trailing { at: 16 }),
                },
                "filter 1 of the list, at byte 15: at byte 16: bytes after the end",
            ),
        ];
        for (unread, text) in said {
            assert_eq!(unread.to_string(), text);
        }
    }

    /// Verifies: REQ-REVOCATION-12, REQ-REVOCATION-33. Technique:
    /// partition. Oracle: specification (a refusal names its fault and the
    /// byte it was found at, CONTRIBUTING §6).
    /// A byte that names nothing the format knows is said with the byte.
    #[test]
    fn a_byte_that_names_nothing_is_said_with_its_byte() {
        let unnamed = Unread::Unnamed {
            at: 17,
            field: "a field",
            found: 9,
        };
        assert_eq!(
            unnamed.to_string(),
            "at byte 17: a field is 9, which names nothing the format knows"
        );
    }
}
