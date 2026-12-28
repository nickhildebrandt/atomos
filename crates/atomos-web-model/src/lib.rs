// SPDX-License-Identifier: Apache-2.0

//! The browser's model: everything a person keeps in the browser, without
//! an engine or a window (browserdesign §5 rows 1-6, 13, 24 and 30, §10).
//!
//! - [`session`]: windows and tabs -- their order, pinned tabs, who opened
//!   whom, each tab's entries with the engine's page states --, restored
//!   lazily, the visible tab first, and what was closed, to be reopened;
//!   private windows, which nothing is written of.
//! - [`discard`]: when a background tab is frozen, and when discarded.
//! - [`history`]: every visit of a kept window, in an append-only log of
//!   CBOR records and an index in memory; cleared by time and by site; most
//!   visited for the start page.
//! - [`bookmarks`]: bookmarks and their tags, as GNOME Web has them, in a
//!   file written whole; the Netscape bookmark file, read and written.
//! - [`downloads`], [`sites`] -- permissions per origin, exceptions to
//!   HTTPS only, pop-ups, the ad blocker's switch per site, zoom --, and
//!   [`search`] engines.
//! - [`ranking`]: the address field's suggestions over the open tabs, the
//!   bookmarks and the history.
//! - [`import`]: a Netscape bookmark file and a GNOME Web profile, read once.
//!
//! **What the model is handed.** The engine parses every address
//! ([`address`]); the model reads no clock but is told the [`moment`]
//! each change happens at; and it writes its files into one directory
//! ([`profile`]), each in a format of its own -- its name, then CBOR
//! (decision 0322) -- replaced whole on the disk, or for the history
//! appended to. The views, the engine and the credential store are not
//! here; no password is ever in this model.
//!
//! A tab of a kept window visits a page, and the history has it; a private
//! window's tab cannot give the history anything:
//!
//! ```
//! use atomos_web_model::address::{Address, Origin};
//! use atomos_web_model::history::{Index, Transition};
//! use atomos_web_model::moment::Moment;
//! use atomos_web_model::session::{Commit, Entry, Kind, PageState, Session};
//!
//! let now = Moment::from_seconds(1_800_000_000).unwrap();
//! let origin = Origin::new("https", "example.org", 443).unwrap();
//! let entry = Entry {
//!     address: Address::new("https://example.org/", Some(origin)).unwrap(),
//!     title: Some("Example".to_owned()),
//!     state: PageState::default(),
//! };
//!
//! let mut session = Session::new();
//! let mut history = Index::new();
//! for kind in [Kind::Kept, Kind::Private] {
//!     let window = session.open_window(kind);
//!     let tab = session.open_tab(window, None, now).unwrap();
//!     let visit = session.commit(tab, Commit::New(entry.clone()), Transition::Typed, now).unwrap();
//!     assert_eq!(visit.is_some(), kind == Kind::Kept);
//!     if let Some(visit) = visit {
//!         history.add(&visit);
//!     }
//! }
//! assert_eq!(history.page("https://example.org/").unwrap().typed(), 1);
//! assert_eq!(history.visits().len(), 1);
//! ```

#![forbid(unsafe_code)]

pub mod address;
pub mod bookmarks;
pub mod discard;
pub mod downloads;
pub mod history;
pub mod import;
pub mod moment;
pub mod profile;
pub mod ranking;
pub mod search;
pub mod session;
pub mod sites;
pub mod stored;
