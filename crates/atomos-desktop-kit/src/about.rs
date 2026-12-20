// SPDX-License-Identifier: Apache-2.0

//! The about dialog every app shows (the desktop's rulebook, R23.12; the
//! owner, 2026-12-20): libadwaita's own `AdwAboutDialog`, laid out as every
//! GNOME app lays it out, carrying
//!
//! - the app's name, icon and summary in the user's language, and that it
//!   is part of the atomos Desktop;
//! - the exact atomos it is: the workspace's version and the commit it was
//!   built from (decision 0068);
//! - its developer and copyright holder, [`DEVELOPER`], and the website;
//! - the upstream project it ports, with its authors credited and its
//!   licence named beside the port's (GPL-3.0 §5(a); decision 0103);
//! - the libraries it links, each pointing at its Debian copyright file;
//! - every licence readable offline: each notice links the text Debian's
//!   `base-files` installs on every machine, never a page on the network
//!   (GPL-3.0 §0's "Appropriate Legal Notices");
//! - what a bug report needs, and nothing of the person: the versions of
//!   atomos, GTK and libadwaita, and the app's identifier.

use std::fmt::Write as _;

use crate::program::{self, Library, Program};
use crate::translation;

/// Where atomos lives (Q-417).
pub const WEBSITE: &str = "https://atomos.ts13.de";

/// Who develops the atomos Desktop and holds its copyright (the owner,
/// 2026-12-20): only the name, no address.
pub const DEVELOPER: &str = "Nick Hildebrandt";

/// The atomos Desktop's copyright line.
pub const COPYRIGHT: &str = "\u{a9} 2026 Nick Hildebrandt";

/// The year the atomos Desktop changed the projects it ports, as the
/// upstream notice states it (GPL-3.0 §5(a): "a relevant date").
pub const CHANGED: &str = "2026";

/// The about dialog of `program`. Its translator credits are the domain's
/// `translator-credits` message, as every GNOME program's are, and none
/// where the language has none.
#[must_use]
pub fn dialog(program: &Program) -> adw::AboutDialog {
    let say = |message| translation::message(program.domain, &message);
    let dialog = adw::AboutDialog::builder()
        .application_name(translation::text(program.domain, program.name))
        .application_icon(program.identifier)
        .comments(format!(
            "{}\n\n{}",
            translation::text(program.domain, program.summary),
            say(translation::PART_OF)
        ))
        .version(atomos_version::STATED)
        .developer_name(DEVELOPER)
        .developers([DEVELOPER].as_slice())
        .copyright(COPYRIGHT)
        .website(WEBSITE)
        .license(notice(
            &say(translation::NO_WARRANTY),
            &[&program.licence.uri(), &say(program.licence.name())],
        ))
        .debug_info(debug_info(program))
        .build();
    let credits = translation::text(program.domain, translation::TRANSLATOR_CREDITS);
    if credits != translation::TRANSLATOR_CREDITS {
        dialog.set_translator_credits(&credits);
    }
    let origin = program.origin;
    dialog.add_credit_section(
        Some(&atomos_gettext::filled(
            &say(translation::AUTHORS_OF),
            &[origin.project],
        )),
        origin.authors,
    );
    dialog.add_legal_section(
        &format!("{} {}", origin.project, origin.version),
        // The dialog reads a legal section's copyright as markup; upstream's
        // line is text ("Bilal Elmoussaoui & Zander Brown").
        Some(&glib::markup_escape_text(origin.copyright)),
        gtk::License::Custom,
        Some(&notice(
            &say(translation::UPSTREAM_LICENCE),
            &[
                &origin.licence.uri(),
                &say(origin.licence.name()),
                CHANGED,
                &program.licence.uri(),
                &say(program.licence.name()),
            ],
        )),
    );
    for library in program::TOOLKIT.iter().chain(program.libraries) {
        dialog.add_legal_section(
            library.name,
            None,
            gtk::License::Custom,
            Some(&notice(
                &say(translation::LIBRARY_LICENCE),
                &[&copyright_file(library)],
            )),
        );
    }
    dialog
}

/// `message`, translated, with `values` -- escaped for the markup the
/// dialog reads its notices as -- in its placeholders.
fn notice(message: &str, values: &[&str]) -> String {
    let escaped: Vec<glib::GString> = values
        .iter()
        .map(|value| glib::markup_escape_text(value))
        .collect();
    atomos_gettext::filled(message, &escaped)
}

/// The `file://` URI of `library`'s Debian copyright file.
#[must_use]
pub fn copyright_file(library: &Library) -> String {
    format!("file:///usr/share/doc/{}/copyright", library.package)
}

/// What a bug report needs of `program`: atomos's identity, the toolkit's
/// versions and the app's identifier -- no path, no name, nothing of the
/// person's.
#[must_use]
pub fn debug_info(program: &Program) -> String {
    let mut info = String::new();
    let _ = writeln!(info, "atomos {}", atomos_version::STATED);
    let _ = writeln!(info, "{}", program.identifier);
    let _ = writeln!(
        info,
        "GTK {}.{}.{}",
        gtk::major_version(),
        gtk::minor_version(),
        gtk::micro_version()
    );
    let _ = writeln!(
        info,
        "libadwaita {}.{}.{}",
        adw::major_version(),
        adw::minor_version(),
        adw::micro_version()
    );
    info
}
