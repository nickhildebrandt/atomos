// SPDX-License-Identifier: Apache-2.0

//! The one engine for every recovery code of atomos (roadmap M4.166): made,
//! worded, shown, confirmed, printed, entered, verified, replaced and
//! recorded the same way, whatever it opens -- the owner's order of
//! 2026-12-24, "one engine for all, never double logic".
//!
//! A leaf without input or output: it draws randomness and derives keys
//! through `atomos-cryptography`, holds every secret in `atomos-secret`'s
//! box, and leaves showing, typing, printing and recording to the programs
//! whose medium each is -- each of which takes this crate's
//! [`Presentation`] and [`read`], and lays out or reads no code by itself.
//!
//! - **Kinds as types** ([`Kind`]): [`ProjectRecoveryKey`],
//!   [`PersonalRecoveryCode`], [`ReleaseRoot`], each fixing where it is
//!   shown, how it is printed, what confirms it, who replaces it and where
//!   it is recorded, in constants no configuration reaches.
//! - **One format** ([`Code`]): a header -- `atomos`, kind, version,
//!   language; not secret, never written as words -- and 24 words of 11
//!   bits carrying the kind's byte and 256 secret bits, plus three
//!   Reed-Solomon check words over GF(2048) bound to the header: 27 words
//!   in nine rows of three. Two codes differ in four words at least, so
//!   either any three wrong words are detected or one is corrected and two
//!   detected; the reader corrects one and detects two, and the public
//!   half a code is verified against catches three. The lists are BIP-39's English and
//!   dys2p's German de-2048 ([`Language`]); the secret is written from its
//!   bits, never from its sentence.
//! - **One reader** ([`read`]): white space, case, hyphens and position
//!   numbers ignored; a word known by four letters; a word that is none
//!   refused at its place; the language told from the first word on one
//!   list alone; one wrong word corrected and named; a code of another kind
//!   refused before any key is derived, naming what it is.
//! - **One derivation** ([`Code::seed`]): HKDF under `atomos recovery v1`,
//!   the kind, the scope and the key's name; verified against the derived
//!   public half alone ([`Construction`]).
//! - **One wrap to a recovery key** ([`Recipient::wrap`],
//!   [`Code::unwrap`]): atomos-cryptography's one wrap, to the HPKE key
//!   pair the code derives, its `info` naming the kind, the scope and the
//!   use, so that a key wrapped to a code opens by that code alone.
//! - **One ceremony** ([`Ceremony`]): made, shown, confirmed and committed,
//!   or abandoned without effect.
//! - **One event shape** ([`Event`]) for each kind's own [`Ledger`].
//! - **One word list for every word atomos shows**: a passphrase proposal
//!   is eleven words of it, 121 bits ([`proposal`]).
//!
//! A first code is begun with its record's proof that it holds none
//! ([`Unrooted`]); a replacement takes the kind's own authority and no
//! other: an administrator replaces the project's recovery key, and only
//! the old code a person's.
//!
//! ```compile_fail,E0308
//! // An administrator's authority replaces no person's code.
//! use atomos_recovery::{Administrator, Ceremony, Language, PersonalRecoveryCode};
//! let ada = Administrator::signed("SHA256:ada");
//! let ceremony = Ceremony::<PersonalRecoveryCode>::replace(&ada, Language::English);
//! ```
//!
//! ```
//! // It replaces the project's recovery key.
//! use atomos_recovery::{Administrator, Ceremony, Language, ProjectRecoveryKey};
//! let ada = Administrator::signed("SHA256:ada");
//! let ceremony = Ceremony::<ProjectRecoveryKey>::replace(&ada, Language::English);
//! ```

#![forbid(unsafe_code)]

mod ceremony;
mod check;
mod code;
mod event;
mod field;
#[cfg(feature = "harness")]
pub mod harness;
mod kind;
mod presentation;
mod proposal;
mod read;
mod words;
mod wrap;

pub use ceremony::{
    Abandonment, Ceremony, Committed, Confirmed, ENDED_AFTER, HIDDEN_AFTER, Mistake, Outcome,
    State, TRIES,
};
pub use code::{Code, Construction, KeyName, Scope, Unmade, Unscoped, Unverified, Verified};
pub use event::{Act, Event, Ledger, NotAUse, Unrooted};
pub use kind::{
    Administrator, Authority, Confirmation, Kind, KindName, PersonalRecoveryCode, PreviousCode,
    Print, ProjectRecoveryKey, Record, ReleaseRoot, Surface, Unprinted, Unshown,
};
pub use presentation::{Cell, Presentation, ROW, ROWS};
pub use proposal::{PROPOSED, proposal};
pub use read::{Correction, Reading, Refusal, read};
pub use words::{Language, Lookup};
pub use wrap::{Recipient, Unwrapped, Wrapping};

/// How many words a code has: 24 that carry it and three that check them.
pub const WORDS: usize = check::WORDS;
