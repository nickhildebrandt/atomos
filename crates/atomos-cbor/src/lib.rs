// SPDX-License-Identifier: Apache-2.0

//! CBOR, the Concise Binary Object Representation (RFC 8949), read and
//! written once for the workspace (decision 0322): what an authenticator
//! sends over CTAP2, what WebAuthn's attestation objects and COSE's keys
//! are written in, and the evidence atomos writes of itself.
//!
//! # Reading
//!
//! [`read`] reads one data item that is the whole of its input,
//! [`read_first`] the first item of a longer one and the byte after it --
//! a credential's public key inside WebAuthn's authenticator data, with the
//! extensions after it. Every byte a reader is handed may come from
//! anybody: an authenticator plugged in, a relying party, a peer. So a
//! reader is total: it ends in a [`Value`] or in an [`Error`] that names
//! the rule broken and the byte it was found at, never in a panic, and
//! nothing it reads is believed of a length it states. A caller states
//! what it admits in an [`Admission`]: how deep items may nest and how
//! many bytes the item may take, which tag numbers it knows, whether it
//! takes floating-point values, and the form it requires, if any. What
//! CTAP2 admits is stated once, as [`Admission::ctap2`], so that every
//! reader of CTAP2 admits the same. A caller whose input may hold a
//! secret reads through [`read_discarding`], which hands it each value read
//! and let go of on a refusal before it is dropped, to wipe.
//!
//! What is read is any well-formed CBOR of definite length, in whatever
//! serialisation its writer chose -- an integer in eight bytes where one
//! would do, a float wider than its value needs, a map's keys in any
//! order -- because a foreign authenticator writes as it was built to, and
//! is read all the same. Integers are read to 64 bits, the negative range
//! exact down to -2^64; text strings are held to UTF-8; half-, single- and
//! double-precision floats are read exactly, NaN's payload included. A map
//! whose keys are equivalent (RFC 8949 section 5.6.1: `0.0` and `-0.0`,
//! `1` and `1` written in two bytes) is refused, as are a tag the caller
//! did not admit and a float where the caller admits none. Simple values
//! are read as `false`, `true`, `null`, `undefined` and [`Simple`] for the
//! unassigned ones; those RFC 8949 reserves are refused.
//!
//! A tag is read as its number and any content, the codec's part being
//! RFC 8949's generic data model alone. Whether the content is what the
//! tag's own definition asks -- text for a date (tag 0), a byte string for
//! a bignum (tags 2 and 3) -- and the tag's own preferred serialisation
//! (section 3.4: a bignum without leading zeroes, and an integer where one
//! holds it) are the caller's that admits the tag by its number: `c2 42 00
//! 01` reads as tag 2 over `h'0001'`, in the deterministic form. Tags are refused
//! unless a caller admits them by number, CTAP2 admits none, and neither
//! WebAuthn's objects nor COSE's keys carry one.
//!
//! # Why no indefinite length
//!
//! RFC 8949 lets a writer begin a string, an array or a map without saying
//! how long it is, and end it with a "break" (section 3.2). The reader
//! refuses it, with a fault of its own ([`Fault::IndefiniteLength`]).
//! Nothing atomos reads uses it: CTAP2's canonical form makes every item
//! definite (CTAP 2.1 section 8), WebAuthn's attestation objects and COSE's
//! keys are written by authenticators in that form, and atomos's own
//! evidence is written deterministically, which forbids it (RFC 8949
//! section 4.2.1). Refusing it removes a second grammar from a reader of
//! hostile input -- chunks of strings that must each be definite and of the
//! string's own type, a break that may stand only where another item
//! could, a map's break never in a value's place (RFC 8949 appendix F
//! lists each way that goes wrong) -- and with it every way an item's end
//! is known only once it has been read: a definite item's length is known
//! from its head, so a reader checks it against what is left before it
//! allocates anything.
//!
//! # The two forms and their key orders
//!
//! Two forms say how a value is written when it may be written in several
//! ways. Both use the preferred serialisation -- every argument (an
//! integer, a length, a tag's number) in the fewest bytes, every float in
//! the narrowest width that holds its value exactly -- and definite lengths
//! alone. They differ in the order of a map's keys, each compared by its
//! encoding:
//!
//! - [`Form::Deterministic`], RFC 8949 section 4.2.1's core deterministic
//!   encoding at the generic data model -- a tag's own preferred
//!   serialisation is its admitting caller's, as above -- for atomos's own
//!   evidence: keys in the bytewise lexicographic order of their encodings. `10`, `100`, `-1`, `"z"`,
//!   `"aa"`, `[100]`, `[-1]`, `false` is that order.
//! - [`Form::Ctap2Canonical`], CTAP 2.1 section 8's canonical form, for
//!   what atomos's authenticator writes: keys by their major type first,
//!   then the shorter encoding first, then bytewise; and no tag anywhere.
//!   `10`, `100`, `-1`, `"z"`, `"aa"`, `[-1]`, `[100]`, `false` is that
//!   order.
//!
//! The two agree wherever keys are integers, strings and simple values, as
//! CTAP2's are, and differ for arrays, maps and tags as keys: `[-1]`,
//! encoded `81 20`, is the shorter key, and `[100]`, encoded `81 18 64`,
//! the bytewise smaller one. Neither is RFC 8949 section 4.2.3's
//! "length-first" order, which puts `-1` before `100` by length alone;
//! CTAP2 compares the major type before the length.
//!
//! [`write()`] writes a value in either form: one writer, the form one
//! parameter, a map's keys put in the form's order by
//! [`Form::compare_keys`]. A value written in a form reads in that form,
//! as the same value; and an input reads as being in a form exactly when
//! writing its value again in that form gives back the same bytes. CTAP2
//! counts a float's width as part of its value; atomos holds RFC 8949's
//! data model, where the width is the serialisation's, so a float is held
//! to the narrowest width in CTAP2's form as well -- and no command or
//! response of CTAP 2.1 carries a float.
//!
//! The reader reports, for each form, the first departure from it it finds
//! ([`Forms::departure`]), reading in the input's order: an item's head and
//! everything inside it before the place of its key in a map, so the byte
//! reported is not always the lowest that departs -- in `a2 82 00 00 00 81
//! 18 01 00` the key at byte 5 is out of order, and the head at byte 6 that
//! is longer than it needs is reported. A caller that requires a form has
//! the input refused at that same departure instead.
//!
//! # What it holds
//!
//! A value is held as [`Value`]: an [`Integer`], bytes, text, an array, a
//! [`Map`] -- its keys kept in an order of their own and never twice --, a
//! tag and its content, `false`, `true`, `null`, `undefined`, a
//! [`Simple`] value or a [`Float`]. Two values are equal as RFC 8949
//! section 5.6.1 says map keys are: `0.0` equals `-0.0`, and NaNs are
//! equal by their payload. Reading takes memory in proportion to the bytes
//! read, never to what a head states: every item takes at least one byte,
//! a value is 32 bytes, and an array or a map grows as its items are read,
//! no room made for the count its head states -- every container of a
//! nesting would make it at once, from the same bytes. Reading and writing
//! recurse once a level: a value read is at most 255 levels deep, and one
//! built by a caller is written as deep as it was built.
//!
//! The crate does no input or output and holds no state: CTAP's relay,
//! WebAuthn's verifier, ACME's device attestation and atomos's evidence
//! each do their own and hand it bytes or a value.

#![forbid(unsafe_code)]

use std::fmt;

pub use float::Float;
pub use form::Form;
pub use map::Map;
pub use read::{Admission, Decoded, Forms, read, read_discarding, read_first};
pub use value::{Integer, Simple, Value};
pub use write::write;

mod float;
mod form;
mod map;
mod read;
mod value;
mod write;

atomos_error::error! {
    /// Why bytes are no CBOR item a reader admits, or a value has no writing
    /// in a form: the rule broken, and the byte it was found at -- of the input
    /// read, or of the encoding being written.
    #[error("{fault} at byte {at}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Error {
        /// Where.
        pub at: usize,
        /// What.
        pub fault: Fault,
    }
}

impl Error {
    /// `fault`, found at `at`.
    #[must_use]
    pub const fn new(at: usize, fault: Fault) -> Self {
        Self { at, fault }
    }
}

atomos_error::error! {
    /// A rule of CBOR, or of what a caller admits, broken.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Fault {
        /// The input ends inside a head, or before the bytes or the items a
        /// head says follow it (RFC 8949 appendix F, "too little data"); the
        /// error is at the input's end.
        #[error("an item cut short")]
        CutShort,
        /// The input, where it is to be one item, or the item, where it is
        /// the first of a longer input, takes more bytes than the caller
        /// admits; the error is at the first byte past the bound.
        #[error("an item longer than admitted")]
        TooLong,
        /// Bytes after the item, where the input is to be one item alone (RFC
        /// 8949 appendix F, "too much data").
        #[error("bytes after the item")]
        TrailingBytes,
        /// Additional information 28, 29 or 30, which RFC 8949 reserves
        /// (section 3; appendix F, subkind 1).
        #[error("additional information RFC 8949 reserves")]
        ReservedAdditionalInformation,
        /// An indefinite-length byte string, text string, array or map (RFC
        /// 8949 section 3.2), which no item read here may have: see the crate's
        /// page.
        #[error("an indefinite length")]
        IndefiniteLength,
        /// An integer or a tag with additional information 31, which RFC 8949
        /// gives no meaning (appendix F, subkind 5).
        #[error("an integer or a tag of indefinite length")]
        IndefiniteIntegerOrTag,
        /// A "break" where no indefinite-length item is open (RFC 8949
        /// appendix F, subkind 4).
        #[error("a break with nothing to end")]
        StrayBreak,
        /// A simple value below 32 written in two bytes (RFC 8949 section 3.3;
        /// appendix F, subkind 2).
        #[error("a simple value below 32 in two bytes")]
        SimpleValueInTwoBytes,
        /// A text string whose bytes are not UTF-8 (RFC 8949 section 5.3.1);
        /// the error is at the first byte that is not.
        #[error("a text string that is not UTF-8")]
        TextNotUtf8,
        /// A map key equivalent to another key of the same map (RFC 8949
        /// section 5.6.1); the error is at the later of the two.
        #[error("a map key twice")]
        DuplicateKey,
        /// Arrays, maps and tags nested deeper than the caller admits.
        #[error("items nested deeper than admitted")]
        TooDeep,
        /// A tag whose number the caller does not admit.
        #[error("tag {0}, which is not admitted")]
        TagNotAdmitted(u64),
        /// A floating-point value, where the caller admits none.
        #[error("a floating-point value, where none is admitted")]
        FloatNotAdmitted,
        /// A departure from a form, where the input was to be in it or the
        /// value written in it.
        #[error("{departure}, which the {form} form does not allow")]
        NotInForm {
            /// The form.
            form: Form,
            /// How the input or the value departs from it.
            departure: Departure,
        },
    }
}

/// How an encoding departs from a [`Form`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Departure {
    /// An argument -- an integer, a length, a tag's number -- in more bytes
    /// than it needs (RFC 8949 section 4.2.1; CTAP 2.1 section 8).
    LongerArgument,
    /// A floating-point value in a width wider than its value needs (RFC
    /// 8949 sections 4.1 and 4.2.1).
    LongerFloat,
    /// A map's key that does not come after the key before it in the
    /// form's order.
    KeyOutOfOrder,
    /// A tag, which CTAP2's form does not allow (CTAP 2.1 section 8).
    Tag,
}

impl fmt::Display for Departure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::LongerArgument => "an argument in more bytes than it needs",
            Self::LongerFloat => "a floating-point value wider than it needs",
            Self::KeyOutOfOrder => "a map key out of order",
            Self::Tag => "a tag",
        })
    }
}
