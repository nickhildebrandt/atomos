// SPDX-License-Identifier: Apache-2.0

//! What every asker of atomos shares ([decision 0297] point 6): the
//! authority, the keyring, the permission service, the Network Manager,
//! the Bluetooth agent and the login daemon each decide by tables of their
//! own -- polkit's actions and the signed administrator list in
//! `atomos-authority-model`, a person's consent in `atomos-permissions`
//! (decision 0274) -- and share three things beneath them:
//!
//! - **[`presence`]**: whether the person is there to be asked, one pure
//!   function over facts its caller read from the kernel, logind and the
//!   compositor -- an active, local, seated session that is no SSH login,
//!   unlocked and shown, the requester in its foreground, the question put
//!   in the protected dialog and not on the requester's own input, and that
//!   dialog there. A fact not handed in is never presence.
//! - **[`verdict`]**: one ordered answer, `Refuse < Ask < Once < Allow`,
//!   with its reason. An error is a refusal by construction: the one way
//!   from a fallible decision to a verdict turns every error into
//!   [`verdict::Answer::Refuse`], and a question is asked only with the
//!   proof of presence in hand.
//! - **[`record`]**: the access record (permissionseverywhere section 7):
//!   one journal entry per decision, its fields `ATOMOS_ACCESS_SUBJECT`,
//!   `_OBJECT`, `_VERB`, `_VERDICT`, `_SOURCE` and `_PRESENT`, written by a
//!   mediator's system unit and counted only where the journal's trusted
//!   fields say it was.
//!
//! The crate reads and writes nothing: the subject is atomos-peer's
//! (decision 0216), read once from the kernel, and its identity is handed
//! in as the caller's own type; a record is bytes the caller sends to the
//! journal and fields the caller read from it.
//!
//! [decision 0297]: ../../../docs/decisions/0297-one-protected-dialog-for-every-secret-and-approval.md

#![forbid(unsafe_code)]

pub mod presence;
pub mod record;
pub mod verdict;
