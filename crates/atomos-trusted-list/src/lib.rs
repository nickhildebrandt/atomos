// SPDX-License-Identifier: Apache-2.0

//! The trust anchors of signatures ([decision
//! 0321](../../../docs/decisions/0321-the-eu-trusted-list-as-trust-anchors.md)):
//! the EU's trusted lists and the organisation's own certificate
//! authorities, which a signature's certificate is held to.
//!
//! - **At build** ([`list`]): the EU's list of the lists (LOTL) and each
//!   territory's list, as ETSI TS 119 612 writes them, read from their XML
//!   and believed only once their `XAdES` signatures verify ([`signature`]):
//!   the LOTL's against the signers the Official Journal publishes (OJ
//!   C/2026/1944), pinned in the crate and held to that publication by a
//!   test, and a territory's against the signers the verified LOTL names
//!   for it. Not pinned by a hash alone: a list nobody verified would make
//!   the trust anchors whatever a download said. A verified list is still
//!   refused when its next update lies before the build's instant or its
//!   sequence number is below the one taken before
//!   ([`list::List::current`]).
//! - **Shipped** ([`anchors`]): what a signature is validated by, typed --
//!   each service of the kinds kept, its certificates, its status from each
//!   instant on and the qualifications each status carried -- and each
//!   territory with no list acceptable named as missing; written as plain
//!   text, a line a fact, and read back at run time by one reader that
//!   reads no XML.
//! - **Judged** ([`anchors::Anchors::judged`]): a certificate's issuer is
//!   granted only by a service whose status was granted at the signing
//!   time, a status before eIDAS as ETSI TS 119 615 maps it; one whose
//!   service carried qualifications is said so, not qualified, until those
//!   are judged; and an issuer from a territory missing is unknown, never
//!   not granted.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod anchors;
pub mod instant;
pub mod list;
pub mod signature;
