// SPDX-License-Identifier: Apache-2.0

//! The signer that answers a build (roadmap M15.155; decision 0056 as
//! amended 2026-12-30, the coordinator's reading D-20261230-0244 of the
//! owner's D-20261230-0055-4): the keys a build never holds, and every
//! request of `atomos-signer`'s protocol a build asks answered by the key
//! it names ([`Keys::answer`]).
//!
//! - **The project's Secure Boot db key** ([`secure_boot`]): a UKI's
//!   Authenticode, over the signed attributes built here from the digest
//!   worked out here of the image handed whole; and, on an administrator's
//!   computer, a kernel module, handed whole, sealed, and checked and hashed
//!   here ([decision 0054]: the platform keyring, the UEFI db, checks a
//!   module the kernel's own keys do not know).
//! - **A machine's PCR policy key** ([`pcr_policy`]): the policy of what
//!   PCR 11 will hold of a UKI handed whole, measured and worked out here.
//!
//! Nothing is signed that was not hashed here: no request carries a digest
//! or a value to be signed (the coordinator's ruling 1 on the enginesigning
//! review).
//! - **A machine's SSH key pairs** ([`ssh`]): made here, or read where they
//!   are kept, their private halves kept for the operator and their public
//!   halves answered alone.
//!
//! Which keys a signer holds is its starter's to say: on an administrator's
//! computer `atomos build` starts this program again beside it, which reads
//! the project's keys where they are kept and answers that build alone over
//! the session it is handed ([`atomos_signer::session::serve`]). No crate of
//! the build engine links this one (`ci/dependency-direction.tsv`): the
//! types that hold a key cannot be written there.
//!
//! A test run's own keys, asked as a build asks them -- the db key's
//! certificate, and a refusal for what no key of the signer's makes:
//!
//! ```
//! use atomos_build_signer::Keys;
//! use atomos_signer::protocol::{Answer, Request};
//!
//! let keys = Keys::of_a_test_run()?;
//! assert!(matches!(
//!     keys.answer(Request::DbCertificate),
//!     Answer::Certificate(_)
//! ));
//! assert!(matches!(
//!     keys.answer(Request::CreateAttestation),
//!     Answer::Refused(_)
//! ));
//! # Ok::<(), atomos_build_signer::Error>(())
//! ```
//!
//! [decision 0054]: ../../../docs/decisions/0054-zfs-the-one-filesystem.md

#![forbid(unsafe_code)]

mod answering;
pub mod pcr_policy;
pub mod secure_boot;
pub mod ssh;

pub use answering::{Error, Held, Keys};
