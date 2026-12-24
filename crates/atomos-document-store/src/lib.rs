// SPDX-License-Identifier: Apache-2.0

//! The library of `atomos-document-store`, atomos's own document store
//! (decision 0334; the owner, 2026-12-20, Q-592: "our own portal front end
//! and document store in Rust", identity from the broker): what its
//! program, its integration tests and its fuzz target link.
//!
//! ## What a document store is
//!
//! A confined app sees none of the person's files. When the person gives it
//! one -- picks it in the file chooser, drops it on its window, opens it
//! with it -- the app is handed a *document*: the file seen in a file system
//! of the app's own, `$XDG_RUNTIME_DIR/doc/<id>/<name>`, which reaches that
//! file and nothing else. The Documents portal,
//! `org.freedesktop.portal.Documents`, is how the portals, the host and the
//! apps make documents and grant them; toolkits speak it unchanged (GTK,
//! Qt, Chromium, Firefox). xdg-document-portal serves it for Flatpak, from
//! one FUSE file system mounted through the setuid `fusermount3` and an
//! app told by `.flatpak-info`; atomos's store mounts with no privilege
//! and tells an app by the connection its view came on.
//!
//! ## The parts
//!
//! - [`documents`]: the documents -- each a name in a directory held
//!   open -- and what each app may with each.
//! - [`view`]: the file system one app sees, answered request by request.
//! - [`protocol`]: the kernel's FUSE protocol, read and written.
//! - [`mount`]: a view's file system mounted in the store's own user
//!   namespace and handed over detached.
//! - [`request`], [`caller`], [`service`]: the store on the person's
//!   bus -- a call read, its caller told by its unit, and every call and
//!   every view's request answered in order on one thread.
//! - [`inspection`]: what a caller's descriptors are, asked of the kernel
//!   by a worker the store waits for no longer than a deadline.

#![forbid(unsafe_code)]

pub mod caller;
pub mod documents;
pub mod inspection;
pub mod mount;
pub mod protocol;
pub mod request;
pub mod service;
pub mod view;

use atomos_journal::Priority;
use atomos_journal::message::Message;

/// Says `text`, an instance of the catalogue's `message`, to the journal
/// at `priority`: the one place the store writes a line (§5d rule 27).
#[track_caller]
pub fn say(
    journal: &mut dyn atomos_journal::Journal,
    priority: Priority,
    message: &'static Message,
    text: impl std::fmt::Display,
) {
    journal.say(priority, message, text);
}
