// SPDX-License-Identifier: Apache-2.0

//! The atomos Desktop's one vocabulary of acts: the word every app, the
//! shell and the greeter name a common act by, each act's keys, the keys
//! the whole desktop gives one meaning, the object nouns and the one
//! sentence of a final act -- held to title case and to one meaning per key
//! by construction, without a toolkit.
//!
//! ## Why it is a crate of its own
//!
//! Before it, the kit held the words of the acts every app has (Quit,
//! Close, Help) and each app worded every other act from its upstream:
//! "Save As" against "Save with another name", "Search" against "Find"
//! against "Find/Replace", `Ctrl+L` the location in Files and "Select
//! current line" in the Text Editor (clarity round 2, root K). One word and
//! one key for one act is held by one catalogue, not by care.
//!
//! It is toolkit-free so that both sides take it: today's GTK kit makes its
//! labels and its key table of it, and the UI library's application layer
//! takes it whole when the kit goes (decision 0393's draft, the own UI
//! library of D-20261226-1736), and so may the models of the shell and the
//! greeter, which know no toolkit. It depends on
//! `atomos-gettext` alone, for the one message type every word of the
//! desktop is.
//!
//! ## What it holds
//!
//! - [`case`]: title case, judged when the program is compiled;
//! - [`key`]: a key and its modifiers, the type every key table is in;
//! - [`acts`]: an act -- its name, its command, its keys -- and the
//!   catalogue of them;
//! - [`table`]: the desktop's one key table -- the keys across the
//!   desktop -- and the check every app's key table is held to;
//! - [`nouns`]: the object nouns;
//! - [`finality`]: the sentence of a final act's question.
//!
//! ## Example
//!
//! An app's row of Save As, named and keyed by the catalogue, keeps every
//! rule of the desktop's key table:
//!
//! ```
//! use atomos_desktop_vocabulary::acts::SAVE_AS;
//! use atomos_desktop_vocabulary::table::{Row, violations};
//!
//! assert_eq!(SAVE_AS.name.identifier, "Save As");
//! assert_eq!(SAVE_AS.command.identifier, "Save _As");
//! assert_eq!(SAVE_AS.keys[0].to_string(), "<Shift><Control>s");
//! let table = [Row {
//!     action: Some("win.save-as"),
//!     title: SAVE_AS.name,
//!     keys: SAVE_AS.keys,
//! }];
//! assert!(violations("atomos-example", false, &table).is_empty());
//! ```

#![forbid(unsafe_code)]

pub mod acts;
pub mod case;
pub mod finality;
pub mod key;
pub mod nouns;
pub mod table;
