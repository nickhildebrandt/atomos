// SPDX-License-Identifier: Apache-2.0

//! The one password policy of an atomos project (decision 0270): what a
//! password a person chooses must be, and how often one may be guessed --
//! the state of the art, NIST SP 800-63B-4, by default, and one
//! implementation every place that sets or checks a person's password
//! calls.
//!
//! - [`normalisation`]: a password's one form, NFKC, and its length in
//!   characters -- what is judged, stored and compared, wherever it was
//!   typed.
//! - [`preparation`]: a password prepared by SASLprep (RFC 4013), the
//!   profile a format or a protocol names for the passwords it compares
//!   as bytes -- PDF 2.0's AES-256 security handler, SCRAM.
//! - [`policy`]: the [`Policy`](policy::Policy) -- a minimum length, 15 by
//!   default, never below 8 -- and the judgement of a new password: its
//!   length, no control character, no word of its context made into a
//!   password, and not on the list of compromised passwords. No rule of
//!   composition and no expiry.
//! - [`blocklist`]: the lists of compromised passwords, as every release
//!   of atomos ships them -- the common list every machine carries
//!   ([`Blocklist::common`](blocklist::Blocklist::common)), Identity's of
//!   the ten million most frequent
//!   ([`Blocklist::extensive`](blocklist::Blocklist::extensive)) and
//!   their passwords a policy of the standard can be given, the `atomos`
//!   tool's
//!   ([`Blocklist::extensive_standard`](blocklist::Blocklist::extensive_standard)):
//!   local, offline, a fingerprint a password, read and searched without a
//!   network, each in a program only where it is asked for.
//! - [`throttle`]: the growing wait after failed attempts, an account at a
//!   time, never a lock that lasts -- kept on the disk, so that whichever
//!   way a person comes to the machine counts against the same account.
//!
//! The crate holds no process and asks nothing of the machine but the
//! throttle's one file: the login daemon, the command line and every
//! service that sets a person's password link it alike.

#![forbid(unsafe_code)]

pub mod blocklist;
pub mod normalisation;
pub mod policy;
pub mod preparation;
pub mod throttle;
