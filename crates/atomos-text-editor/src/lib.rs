// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Text Editor of the atomos Desktop: GNOME Text Editor ported to
//! Rust on GTK 4, libadwaita and GtkSourceView (docs/desktop/ports/
//! text-editor.md).
//!
//! The model -- what a document's modelines, `.editorconfig` files and
//! language say of its settings, the session kept between runs, the command
//! line -- is `atomos-text-editor-model`, without a screen. This crate holds
//! the `ViewModels`, which are `GObjects` (the [`session::Session`] of
//! documents and what is kept between runs, which holds no widget, a
//! page's [`page_settings::PageSettings`], the [`properties::Properties`] of
//! the page shown), the views, whose layout is GtkBuilder XML in
//! `data/ui/`, and the program that joins them, whose
//! [`application::Windows`] makes the windows and opens the session's
//! documents in them; its main menu offers the actions apps offer on the
//! file shown ([`file_actions`], decision 0329).

#![forbid(unsafe_code)]

pub mod application;
pub mod consent;
pub mod document;
pub mod drafts;
pub mod encoding_dialog;
pub mod file_actions;
pub mod folder_pane;
pub mod journal;
pub mod keeping;
pub mod keys;
pub mod language_dialog;
pub mod messages;
pub mod open_popover;
pub mod page;
pub mod page_settings;
pub mod position_label;
pub mod preferences;
pub mod print;
pub mod properties;
pub mod recent;
pub mod recent_row;
pub mod resources;
pub mod save_changes;
pub mod search_bar;
pub mod session;
pub mod settings;
pub mod source_map;
pub mod source_view;
pub mod statusbar;
pub mod style;
pub mod window;
pub mod worker;
