// SPDX-License-Identifier: Apache-2.0

//! The about dialog every app shows: its name, icon and summary in the
//! user's language, the exact atomos it is -- the workspace's version and
//! the commit it was built from (decision 0068) -- atomos as its developer,
//! and the upstream project it ports named, with its copyright and licence,
//! as its origin (decision 0103).

use crate::program::Program;
use crate::translation;

/// Where atomos lives (Q-417).
pub const WEBSITE: &str = "https://atomos.ts13.de";

/// Who makes the atomos Desktop.
pub const DEVELOPER: &str = "atomos";

/// The about dialog of `program`. Its translator credits are the domain's
/// `translator-credits` message, as every GNOME program's are, and none
/// where the language has none.
#[must_use]
pub fn dialog(program: &Program) -> adw::AboutDialog {
    let credits = translation::text(program.domain, translation::TRANSLATOR_CREDITS);
    let dialog = adw::AboutDialog::builder()
        .application_name(translation::text(program.domain, program.name))
        .application_icon(program.identifier)
        .comments(translation::text(program.domain, program.summary))
        .version(atomos_version::STATED)
        .developer_name(DEVELOPER)
        .website(WEBSITE)
        .license_type(program.licence)
        .build();
    if credits != translation::TRANSLATOR_CREDITS {
        dialog.set_translator_credits(&credits);
    }
    let origin = program.origin;
    dialog.add_legal_section(
        &format!("{} {}", origin.project, origin.version),
        Some(&format!("{}\n{}", origin.copyright, origin.website)),
        origin.licence,
        None,
    );
    dialog
}
