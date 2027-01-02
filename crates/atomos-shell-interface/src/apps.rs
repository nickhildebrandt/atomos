// SPDX-License-Identifier: GPL-3.0-or-later

//! The apps the shell lists and finds as the person types, from the one
//! table of the applications installed (`atomos_desktop_entry::installed`)
//! that the providers and the file actions read too: an app is listed
//! where a person is shown it in the session's desktops (GIO's
//! `g_app_info_should_show`) and a launcher reaches it by D-Bus activation
//! (decision 0239), the one way the shell starts an app.
//!
//! A search reads the table alone, no file: each app matched by its name,
//! its generic name and its keywords, in the person's language, and its
//! desktop file ID, by the desktop's one matching (decision 0205,
//! `atomos_matching`'s terms contained whole), the best match first, and
//! of one rank in the one order of names. What the person chose before
//! ranks nothing here: that is the overview's (roadmap M22.50).

use std::cmp::Reverse;

use atomos_desktop_entry::entry::{Flag, GROUP};
use atomos_desktop_entry::installed::{App, Installed};
use atomos_desktop_entry::keyfile::Locale;
use atomos_matching::{Pattern, Rank};

use crate::declaration;

/// The key of an entry's keywords, a list in the person's language.
const KEYWORDS: &str = "Keywords";

/// The key of an entry's generic name.
const GENERIC_NAME: &str = "GenericName";

/// Whether `app` is one the shell lists in the desktops `desktops`: shown
/// there, and reached by D-Bus activation by the name its ID makes.
#[must_use]
pub fn listed(app: &App, desktops: &[String]) -> bool {
    app.shown(desktops)
        && app.entry().is(Flag::DBusActivatable)
        && declaration::bus_name(app.id()).is_some()
}

/// The texts `app` is found by, in `locale`.
fn texts(app: &App, locale: Option<&Locale>) -> Vec<String> {
    let entry = app.entry();
    let keywords = locale
        .and_then(|locale| entry.key_file().localised(GROUP, KEYWORDS, locale))
        .or_else(|| entry.key_file().value(GROUP, KEYWORDS))
        .and_then(|value| value.list().ok())
        .unwrap_or_default();
    let mut texts = vec![app.name(locale)];
    texts.extend(entry.string(GENERIC_NAME, locale));
    texts.extend(keywords);
    texts.push(app.id().to_owned());
    texts
}

/// The best rank of `app`'s texts in `locale` that `pattern` matches.
fn ranked(pattern: &Pattern, app: &App, locale: Option<&Locale>) -> Option<Rank> {
    texts(app, locale)
        .iter()
        .filter_map(|text| pattern.contained_rank(text))
        .max()
}

/// The apps of `installed` the shell lists in `desktops` that `typed`
/// finds, `most` of them at most: the best match first, and of one rank
/// by their names in `locale`, then by their IDs. None where `typed` holds
/// no term.
#[must_use]
pub fn found<'a>(
    installed: &'a Installed,
    typed: &str,
    locale: Option<&Locale>,
    desktops: &[String],
    most: usize,
) -> Vec<&'a App> {
    let Some(pattern) = Pattern::new(typed) else {
        return Vec::new();
    };
    let mut found: Vec<(Reverse<Rank>, String, &App)> = installed
        .apps()
        .iter()
        .filter(|app| listed(app, desktops))
        .filter_map(|app| {
            let rank = ranked(&pattern, app, locale)?;
            Some((Reverse(rank), app.name(locale), app))
        })
        .collect();
    found.sort_by(|(rank, name, app), (other_rank, other_name, other)| {
        rank.cmp(other_rank)
            .then_with(|| atomos_matching::compare_names(name, other_name))
            .then_with(|| app.id().cmp(other.id()))
    });
    found
        .into_iter()
        .take(most)
        .map(|(_, _, app)| app)
        .collect()
}
