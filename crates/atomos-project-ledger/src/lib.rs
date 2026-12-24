// SPDX-License-Identifier: Apache-2.0

//! The project ledger (Q-491, research `project-store.md` §6.3, roadmap
//! M9.39, [decision 0349](../../../docs/decisions/0349-the-project-ledger.md)):
//! the project's acts -- proposals, approvals and publications, the
//! administrators, the recovery key, the vault, the device directory,
//! incidents, erasure -- as entries of a log of the one engine
//! (`atomos-ledger`, decision 0307), each a statement of the one form
//! (`atomos-statement`), and each verified where it stands.
//!
//! - [`kind`]: the closed catalogue of kinds, each with its namespace, who
//!   signs it and the four-eyes rule of its class.
//! - [`entry`]: an entry's envelope -- its day, the checkpoint its actor
//!   saw -- and the bodies of the kinds typed here.
//! - [`rights`]: the administrators and the recovery key at a position,
//!   the fold of the entries before it.
//! - [`verify`]: verification at a position, a pure function of the
//!   ledger.
//! - [`replica`]: the ledger in a directory beside the project's file, and
//!   the refusals of a rollback and a fork.
//!
//! A project's first entry, its first owner admitting themselves, signed
//! and judged at the ledger's first position:
//!
//! ```
//! use atomos_project_ledger::entry::{Appointed, Body, Entry, Keyed};
//! use atomos_project_ledger::verify::State;
//! use atomos_statement::{Digest, Signed};
//! use atomos_vault::administrator::rights::Grants;
//! use atomos_vault::administrator::{Day, PrivateKey};
//!
//! let mut state = State::new();
//! let owner = PrivateKey::generate()?;
//! let created: Day = "2026-11-24".parse()?;
//! let admission = Entry {
//!     day: "2026-12-20".parse()?,
//!     after: state.seen(),
//!     body: Body::Admission {
//!         key: Keyed {
//!             key: owner.public()?,
//!             created,
//!             expires: created.years_later(1),
//!         },
//!         person: Digest::of("atomos example", b"the owner's encrypted record"),
//!         appointed: Appointed {
//!             external: false,
//!             grants: Grants::full(),
//!         },
//!     },
//! };
//! let signed = Signed::made(admission.statement()?, &owner)?;
//!
//! let accepted = state.accept(&signed.bytes())?;
//! assert_eq!((accepted.position, state.position()), (0, 1));
//! assert!(state.rights().administrator(&accepted.digest).is_some());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod entry;
pub mod kind;
pub mod replica;
pub mod rights;
pub mod verify;
