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
//!   refused when its next update lies before the build's instant, its
//!   sequence number is below the one taken before, or its signer's
//!   certificate is not valid at the build's instant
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
//!
//! The validator starts from the anchors' file an image ships, read once
//! and written back as the same anchors:
//!
//! ```
//! use atomos_trusted_list::anchors::{Anchors, Unreadable};
//!
//! let text = "atomos-trust-anchors\n\
//!             lotl 1 2026-01-01T00:00:00Z -\n\
//!             territory XX 1 2026-01-01T00:00:00Z -\n\
//!             provider P\n\
//!             service S\n\
//!             period 2020-01-01T00:00:00Z granted CA/QC\n";
//! let anchors = Anchors::read(text)?;
//! let codes: Vec<&str> = anchors
//!     .territories
//!     .iter()
//!     .map(|territory| territory.code.as_str())
//!     .collect();
//! assert_eq!(codes, ["XX"]);
//! assert_eq!(Anchors::read(&anchors.written())?, anchors);
//! # Ok::<(), Unreadable>(())
//! ```

#![forbid(unsafe_code)]

pub mod anchors;
pub mod instant;
pub mod list;
pub mod signature;
