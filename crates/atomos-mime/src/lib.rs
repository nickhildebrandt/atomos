// SPDX-License-Identifier: Apache-2.0

//! The shared MIME database of freedesktop.org's Shared MIME-info
//! Database specification, as shared-mime-info 2.4 publishes it: its
//! compiled cache,
//! `mime.cache` of version 1.2, read ([`read`]) and written from the
//! packages' definitions ([`compiled`]), and what every program of
//! atomos asks of it -- a file's type by its name, then by its content
//! within a bounded read, in the specification's checking order wherever
//! it speaks and, where it leaves the choice, as serves a person best, each
//! such choice named ([`Database::guess`]), whether one type is
//! another ([`Database::is_a`]), its icon's names
//! ([`Database::icon_names`]) and its description in the person's
//! languages ([`comment`]). One crate for the format: the image's build
//! writes the cache through it, and atomos's programs are to read it
//! through it as they come -- the launcher, Files, the portal and the apps
//! (04-openingfiles and the desktop's ports) -- so that the cache a foreign
//! program reads, GLib's reader inside Chromium and GStreamer, is the one
//! atomos's own programs read.
//!
//! The database is a directory, `/usr/share/mime` on an image: the
//! packages' definitions under `packages/`, the cache beside them, and a
//! document for each type, `<media>/<subtype>.xml`, holding its
//! descriptions ([`document`]). [`compiled`] makes the cache and the
//! documents from the definitions, as the specification's
//! `update-mime-database` does, the volumes' `treemagic` GIO reads beside
//! them, and the list of `types` Qt's reader takes; the files it makes are
//! the database but the definitions and the text files a reader takes only
//! where it finds no cache.
//!
//! ```
//! let package = br#"<?xml version="1.0" encoding="UTF-8"?>
//! <mime-info xmlns="http://www.freedesktop.org/standards/shared-mime-info">
//!   <mime-type type="text/x-note">
//!     <comment>Note</comment>
//!     <comment xml:lang="de">Notiz</comment>
//!     <glob pattern="*.note"/>
//!   </mime-type>
//! </mime-info>"#;
//! let files = atomos_mime::compiled(&[("notes.xml", &package[..])])?;
//! let database = atomos_mime::read(&files["mime.cache"])?;
//! assert_eq!(database.guess(Some("Shopping.NOTE"), None), "text/x-note");
//! assert!(database.is_a("text/x-note", "text/plain"));
//! let document = &files[&atomos_mime::document("text/x-note")];
//! assert_eq!(
//!     atomos_mime::comment(document, &["de_DE.UTF-8"])?.as_deref(),
//!     Some("Notiz")
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod cache;
mod comment;
mod database;
mod guess;
mod packages;

pub use cache::{Unread, read};
pub use comment::{Undescribed, comment, document};
pub use database::{Database, Glob, Magic, Matchlet};
pub use packages::{Flaw, Undefined, compiled};
