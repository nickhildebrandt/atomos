// SPDX-License-Identifier: Apache-2.0

//! The admission register (decision 0379): every decision on whether a
//! subject of a project is admitted -- an atomos device, a guest, a foreign
//! device, an administrator's key, a plane instance, an issuing authority,
//! a service's certificate -- is a signed act in one append-only log per
//! project, on the one log engine (decision 0307). It replaces the approval
//! list (roadmap M18.8), the device directory's decisions and the
//! administrator list's grants, and every list a use of atomos once kept of
//! its own.
//!
//! - [`identity`]: the subjects and their identity ids.
//! - [`act`]: an act, a statement of the one form (`atomos-statement`) in
//!   its kind's namespace, and its signatures, read by the form's one
//!   reader within its one pair of bounds.
//! - [`standing`]: what the register says now, and the one rule of who
//!   signs what, which the writer and every acceptor run before an entry is
//!   logged -- over the register alone, reading no clock -- and which a
//!   record outside it asks of its own signers: the project ledger's
//!   entries (decision 0349 as amended on 2026-12-27), which keep no list
//!   of who may sign.
//! - [`brake`]: the velocity brake's judgement, the writer's alone.
//! - [`entry`]: an act as the writer logs it.
//! - [`checkpoint`]: the register's head, and its strict reader.
//! - [`device`]: what atomos Setup read of the machine it admits and
//!   proved by its TPM's quote, an admission's part (roadmap M8.14).
//! - [`kept`]: the register as a log in a directory, read and written, and
//!   replayed to the head a record outside it names.
//! - [`answer`]: the register's answers on a machine -- the one table of
//!   standing compiled from the logged entries the machine holds, a carried
//!   grant kept out of it, written once and kept when a compile fails
//!   (decisions 0379 item 9 and 0415 item 6).
//!
//! **Nothing takes effect before it is logged** (0379 item 4): there is no
//! pending act and no revert. Where a project has a plane, the writer and
//! the majority of the sites' acceptors that certify an entry are the
//! register's global record (roadmap M18.15); where it has none, the one
//! administrator's command line writes the register in the project's store
//! (item 15).
//!
//! ```
//! use atomos_register::identity::{Id, Subject};
//! use atomos_register::standing::Register;
//!
//! // A project's register before its first act: nobody admitted, and no
//! // recovery key named.
//! let register = Register::new("office");
//! assert_eq!(register.project(), "office");
//! assert_eq!(register.subjects().count(), 0);
//! assert!(register.recovery().is_none());
//! // A subject is known by the id of its project, kind and public identity.
//! let laptop = Id::of("office", Subject::Device, &[7; 32]);
//! assert_eq!(laptop, Id::of("office", Subject::Device, &[7; 32]));
//! assert_ne!(laptop, Id::of("shop", Subject::Device, &[7; 32]));
//! assert!(register.subject(&laptop).is_none());
//! ```

#![forbid(unsafe_code)]

pub mod act;
pub mod answer;
pub mod brake;
pub mod checkpoint;
pub mod device;
pub mod entry;
pub mod identity;
pub mod kept;
pub mod standing;
