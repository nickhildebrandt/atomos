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
//! - [`act`]: an act, its signatures in its kind's namespace, and its
//!   strict reader.
//! - [`standing`]: what the register says now, and the one rule of who
//!   signs what, which the writer and every acceptor run before an entry is
//!   logged -- over the register alone, reading no clock.
//! - [`brake`]: the velocity brake's judgement, the writer's alone.
//! - [`entry`]: an act as the writer logs it.
//! - [`checkpoint`]: the register's head, and its strict reader.
//! - [`kept`]: the register as a log in a directory, read and written.
//!
//! **Nothing takes effect before it is logged** (0379 item 4): there is no
//! pending act and no revert. Where a project has a plane, the writer and
//! the majority of the sites' acceptors that certify an entry are the
//! register's global record (roadmap M18.15); where it has none, the one
//! administrator's command line writes the register in the project's store
//! (item 15).

#![forbid(unsafe_code)]

pub mod act;
pub mod brake;
pub mod checkpoint;
pub mod entry;
pub mod identity;
pub mod kept;
pub mod standing;
