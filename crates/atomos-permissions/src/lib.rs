// SPDX-License-Identifier: Apache-2.0

//! The one permission model of atomos (decision 0274; the owner,
//! 2026-12-22: "like Android and iOS, clean, without duct tape"): whether an
//! app, a service or a program of the person's may have a sensitive
//! resource -- the location, a camera, a microphone, the screen, running in
//! the background, the notifications, Bluetooth, a device, a file, another
//! app's secrets, the keyboard while another window has it.
//!
//! ## Two ways to grant, and no third
//!
//! - **The person's consent**, asked once at the first use -- always, only
//!   this time, approximately for the location, or never --, remembered,
//!   and changed on the privacy pages of Settings.
//! - **The project's grant**, for an app or a service the project file
//!   declares, built into the signed image, given by the subject's identity
//!   with no prompt.
//!
//! A grant is never read from a file, a unit or an environment the person's
//! processes may write: the project's table is the signed image's, and a
//! person's is kept where only the permission service writes.
//!
//! ## What this crate holds
//!
//! The model alone, which the permission service and every mediator share
//! -- one vocabulary, one format, one decision:
//!
//! - [`resource`]: the resources, and how much of one a grant gives;
//! - [`subject`]: who asks, told by the mediator from what the kernel and
//!   the image say, never from the asker's word;
//! - [`table`]: a table of grants, the project's or a person's, in its one
//!   text form;
//! - [`once`]: "only this time", held while one instance runs;
//! - [`decision`]: the decision every mediator asks for, and the keeping of
//!   the person's reply;
//! - [`history`]: the uses of the last seven days, for the privacy pages.
//!
//! The permission service that keeps the tables and asks the person
//! through the compositor's trusted prompt, and the mediators that ask it
//! -- the portal, the location service, the Secret Service, PipeWire's
//! access --, are roadmap M22.174 and M22.175.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod decision;
pub mod history;
pub mod once;
pub mod resource;
pub mod subject;
pub mod table;

/// Where the build writes the project's table into the image: the grants
/// the project file gives apps and services, `/etc` the signed image's own.
pub const PROJECT: &str = "/etc/atomos/permissions";

/// Where the permission service keeps each person's table and history,
/// `<uid>` and `<uid>.history` under it: its own state directory, which no
/// process of a person's may write.
pub const STATE: &str = "/var/lib/atomos-permissions";
