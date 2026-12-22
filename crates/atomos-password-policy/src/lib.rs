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
//! - [`policy`]: the [`Policy`](policy::Policy) -- a minimum length, 15 by
//!   default, never below 8 -- and the judgement of a new password: its
//!   length, no control character, no word of its context made into a
//!   password, and not on the list of compromised passwords. No rule of
//!   composition and no expiry.
//! - [`blocklist`]: the list of compromised passwords, as every release of
//!   atomos ships it
//!   ([`Blocklist::shipped`](blocklist::Blocklist::shipped)): local,
//!   offline, a fingerprint a password, read and searched without a
//!   network.
//! - [`throttle`]: the growing wait after failed attempts, an account at a
//!   time, never a lock that lasts -- kept on the disk, so that whichever
//!   way a person comes to the machine counts against the same account.
//!
//! The crate holds no process and asks nothing of the machine but the
//! throttle's one file: the login daemon, the command line and every
//! service that sets a person's password link it alike.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod blocklist;
pub mod normalisation;
pub mod policy;
pub mod throttle;
