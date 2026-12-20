// SPDX-License-Identifier: Apache-2.0

//! An app's page of the manual, held to be written (the desktop's rulebook,
//! R23.11): F1 opens `<manual>/<page>.html`, which the manual's build makes
//! of `manual/src/<page>.md` where `manual/src/SUMMARY.md` lists it, so a
//! page that is not written, or not listed, fails the app's test rather
//! than a person's F1.

use std::path::Path;

/// What is missing of `page` -- a page of the manual named as
/// `Program::manual` names it, `desktop/calculator` -- in the manual's
/// sources under `source` (`manual/src`). One sentence each; empty where
/// nothing is.
#[must_use]
pub fn missing(source: &Path, page: &str) -> Vec<String> {
    let mut found = Vec::new();
    let file = format!("{page}.md");
    if !source.join(&file).is_file() {
        found.push(format!("the manual has no page {file}"));
    }
    match std::fs::read_to_string(source.join("SUMMARY.md")) {
        Ok(summary) if summary.contains(&format!("]({file})")) => {}
        Ok(_) => found.push(format!("the manual's SUMMARY.md does not list {file}")),
        Err(error) => found.push(format!(
            "the manual's SUMMARY.md could not be read: {}",
            atomos_journal::said(&error)
        )),
    }
    found
}
