// SPDX-License-Identifier: Apache-2.0

//! The journal of an app of the atomos Desktop. What the app says itself is
//! an entry of a message of the journal's catalogue, said by atomos-journal's
//! one `say` (§5d rule 27, decision 0256): `atomos_journal::say(priority,
//! &MESSAGE, text)`, a failure with every cause under it
//! (`atomos_error::said`, §5d rule 39) -- the app's own messages in
//! `atomos_journal::message::<app>`, those every app says alike in
//! `atomos_journal::message::desktop`. What the libraries the program links
//! say through GLib's logging -- GLib's, GTK's, libadwaita's -- reaches the
//! same journal, through the one writer of [`library`].

pub mod library;
