// SPDX-License-Identifier: Apache-2.0

//! The project ledger (Q-491, research `project-store.md` §6.3, roadmap
//! M9.39, [decision 0349](../../../docs/decisions/0349-the-project-ledger.md)
//! as amended on 2026-12-27): the project's acts -- versions and
//! publications, the vault's writes, incidents, the lock list, erasure --
//! as entries of a log of the one engine (`atomos-ledger`, decision 0307),
//! each a statement of the one form (`atomos-statement`) signed by its
//! actor alone (D-20261227-1912: no act needs a second administrator's
//! approval), and each verified where it stands.
//!
//! **Who may sign is the admission register's alone**
//! ([decision 0379](../../../docs/decisions/0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)):
//! the administrators, their rights, the recovery key and every device's
//! standing are acts of the register, and the ledger keeps no list of its
//! own. Every entry names the register's head it was judged against, so
//! that a later change of rights neither voids nor forges it.
//!
//! - [`kind`]: the closed catalogue of kinds, each with its namespace and
//!   who signs it.
//! - [`entry`]: an entry's envelope -- its day, the ledger's checkpoint its
//!   actor saw, the register's head its actor was judged against -- and
//!   the bodies of the kinds typed here.
//! - [`verify`]: verification at a position, a pure function of the
//!   ledger and the register.
//! - [`replica`]: the ledger in a directory beside the project's file, and
//!   the refusals of a rollback and a fork.
//!
//! A version proposed by a project's one administrator, signed and judged
//! at the ledger's first position against a register that names no one:
//! refused, as nobody may sign there.
//!
//! ```
//! use atomos_project_ledger::entry::{Body, Entry};
//! use atomos_project_ledger::verify::{Error, State};
//! use atomos_register::kept::Read;
//! use atomos_statement::{Digest, Signed};
//! use atomos_vault::administrator::PrivateKey;
//!
//! let mut state = State::new(Read::empty("office"));
//! let administrator = PrivateKey::generate()?;
//! let version = Entry {
//!     day: "2026-12-27".parse()?,
//!     after: state.seen(),
//!     register: state.register_head(),
//!     body: Body::Version {
//!         parent: None,
//!         tree: Digest::of("atomos example", b"the project's files"),
//!         message: "the first version".to_owned(),
//!     },
//! };
//! let signed = Signed::made(version.statement()?, &administrator)?;
//!
//! let refused = state.accept(&signed.bytes()).expect_err("nobody may sign");
//! assert!(matches!(refused.why, Error::Register { size: 0, .. }));
//! assert_eq!(state.position(), 0);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod entry;
pub mod kind;
pub mod replica;
pub mod verify;
