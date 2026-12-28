// SPDX-License-Identifier: Apache-2.0

//! The one store of unsaved work for every app of the atomos Desktop
//! (roadmap M22.384; D-20261224-1434-7, "every app keeps unsaved work";
//! the desktop's rulebook, R22.13). It holds no toolkit, so the apps of the
//! GTK kit and of the desktop's own library keep their drafts in it alike,
//! and another program of the person's -- the operations service, which
//! exports what a draft holds -- reads it as the app does.
//!
//! A draft is what an app keeps of work not saved yet: a text typed, a
//! photo's edit, a document's scanned pages. The store keeps each as
//! parts, each a file written once and never written over, and an index
//! that names them, written last; a version of many parts is written as one
//! batch, so a crash or a power cut leaves the old version whole or the new
//! one ([`Store::write`]). It keeps a draft until its app ends it, because the
//! work is in its document or the person agreed to lose it, and removes
//! only what a stopped write left.
//!
//! - the names: the [`App`], the [`DraftName`], a part's [`Label`] and its
//!   number, its [`Part`];
//! - [`index`]: a draft's index, read and written;
//! - the [`Store`]: its [`Version`]s, its readings ([`Kept`]), its endings
//!   ([`Ending`]) and its rule of retention ([`Store::swept`]).
//!
//! An app writes a version a moment after a change, reads it back at its
//! start, and ends it once its work is saved:
//!
//! ```
//! use atomos_drafts::{Content, Ending, Newer, Store, Version};
//!
//! let home = tempfile::tempdir()?;
//! let store = Store::in_directory(home.path().join("drafts"));
//! let draft = "notes".parse()?;
//! let text = "text".parse()?;
//! store.write(&draft, &Version::new().with(text, Content::New(b"Dear Ada,")))?;
//!
//! // At the next start: the version, whole.
//! let kept = store.read(&draft, 1 << 20)?.ok_or("kept")?;
//! assert_eq!(kept.first(&"text".parse()?), Some(&b"Dear Ada,"[..]));
//!
//! // Saved: the file holds its work, and nothing is lost when it goes.
//! let saved = Newer::File("/home/ada/letter.txt".to_owned());
//! store.end(&draft, Ending::Superseded(saved))?;
//! assert_eq!(store.read(&draft, 1 << 20)?, None);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod index;
mod names;
mod store;

pub use names::{App, DraftName, LONGEST_LABEL, LONGEST_NAME, Label, Naming, Part, Unnamed};
pub use store::{
    Confirmation, Content, Ending, Error, Held, INDEX, Kept, Listed, Newer, STAGING, Store, Swept,
    Version, Written,
};
