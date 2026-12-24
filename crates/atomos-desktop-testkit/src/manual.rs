// SPDX-License-Identifier: Apache-2.0

//! An app's page of the manual, held to be written where the desktop's
//! rulebook puts it (R23.11): F1 opens `<manual>/<page>.html`, which the
//! manual's build makes of `manual/src/<page>.md` where
//! `manual/src/SUMMARY.md` lists it, so a page that is not written, or not
//! listed, fails the app's test rather than a person's F1. Each app's page
//! is `desktop/<app>`, in the manual's desktop directory. This module holds
//! the page there, written and listed somewhere in `SUMMARY.md`; that the
//! manual's desktop part lists the directory whole -- so that a desktop
//! machine claims the page (`desktop:manual/<page>.html`) -- is held by
//! atomos-config's test
//! `schema::desktop::the_manual_s_own_desktop_part_lists_every_page_of_its_directory_once`,
//! not here.

use std::path::Path;

/// The manual's desktop directory, which holds each app's page (R23.11).
const DIRECTORY: &str = "desktop/";

/// What is missing or misplaced of `page` -- a page of the manual named as
/// `Program::manual` names it, `desktop/calculator` -- in the manual's
/// sources under `source` (`manual/src`): a page outside the desktop
/// directory, unwritten, or not listed. One sentence each; empty where
/// nothing is.
#[must_use]
pub fn missing(source: &Path, page: &str) -> Vec<String> {
    let mut found = Vec::new();
    if page
        .strip_prefix(DIRECTORY)
        .is_none_or(|app| app.is_empty() || app.contains('/'))
    {
        found.push(format!(
            "the page {page} is not in the manual's desktop directory, {DIRECTORY}<app>"
        ));
    }
    let file = format!("{page}.md");
    if !source.join(&file).is_file() {
        found.push(format!("the manual has no page {file}"));
    }
    match std::fs::read_to_string(source.join("SUMMARY.md")) {
        Ok(summary) if summary.contains(&format!("]({file})")) => {}
        Ok(_) => found.push(format!("the manual's SUMMARY.md does not list {file}")),
        Err(error) => found.push(format!(
            "the manual's SUMMARY.md could not be read: {}",
            atomos_error::said(&error)
        )),
    }
    found
}
