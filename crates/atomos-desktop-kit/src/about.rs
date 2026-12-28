// SPDX-License-Identifier: Apache-2.0

//! The about dialog every app shows (the desktop's rulebook, R23.12; the
//! owner, 2026-12-20): libadwaita's own `AdwAboutDialog`, laid out as every
//! GNOME app lays it out, carrying
//!
//! - the app's name, icon and summary in the user's language, and that it
//!   is part of the atomos Desktop;
//! - the release of atomos it is, [`atomos_version::VERSION`] alone, as
//!   every GNOME app shows its version (the owner, 2026-12-21: no commit
//!   beside it);
//! - its developer and copyright holder, [`DEVELOPER`], and the website;
//! - the upstream project it ports, as the app's manifest declares it --
//!   its own name and the release followed, or the day of the commit
//!   followed, never a commit's digits -- with its authors credited and
//!   its licence named beside the port's (GPL-3.0 §5(a); decision 0103);
//! - the libraries it links, each pointing at its Debian copyright file;
//! - every licence readable offline: each notice links the text Debian's
//!   `base-files` installs on every machine, never a page on the network
//!   (GPL-3.0 §0's "Appropriate Legal Notices");
//! - what a bug report needs, and nothing of the person, under
//!   Troubleshooting's Debug Info, where GNOME apps keep it: the exact
//!   atomos -- its version and the commit it was built from (decision
//!   0068) -- the versions of GTK and libadwaita, and the app's identifier.

use std::fmt::Write as _;

use atomos_attribution::{Point, Upstream};

use crate::program::{self, Library, Program};
use crate::translation;

/// Where atomos lives (Q-417).
pub const WEBSITE: &str = atomos_namespace::website!();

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
        .application_icon(program.identifier.word())
        .comments(format!(
            "{}\n\n{}",
            translation::text(program.domain, program.summary),
            say(translation::PART_OF)
        ))
        // The release alone: the commit it was built from is the debug
        // info's ([`debug_info`]), where a bug report finds it.
        .version(atomos_version::VERSION)
        .developer_name(DEVELOPER)
        .developers([DEVELOPER].as_slice())
        .copyright(COPYRIGHT)
        .website(WEBSITE)
        .license(notice(
            &say(translation::NO_WARRANTY),
            &[
                &program.licence.uri(),
                &say(translation::licence(program.licence)),
            ],
        ))
        .debug_info(debug_info(program))
        .build();
    let credits = translation::text(program.domain, translation::TRANSLATOR_CREDITS);
    if credits != translation::TRANSLATOR_CREDITS {
        dialog.set_translator_credits(&credits);
    }
    let origin = program.origin;
    let upstream = origin.upstream;
    dialog.add_credit_section(
        Some(&atomos_gettext::filled(
            &say(translation::AUTHORS_OF),
            &[upstream.title],
        )),
        origin.authors,
    );
    dialog.add_legal_section(
        &heading(program, &upstream),
        // The dialog reads a legal section's copyright as markup; upstream's
        // line is text ("Bilal Elmoussaoui & Zander Brown").
        Some(&glib::markup_escape_text(origin.copyright)),
        gtk::License::Custom,
        Some(&notice(
            &say(translation::UPSTREAM_LICENCE),
            &[
                &upstream.licence.uri(),
                &say(translation::licence(upstream.licence)),
                CHANGED,
                &program.licence.uri(),
                &say(translation::licence(program.licence)),
            ],
        )),
    );
    for library in program::TOOLKIT.iter().chain(&program.libraries()) {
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
    for source in program.sources {
        dialog.add_legal_section(
            source.name,
            None,
            gtk::License::Custom,
            Some(&notice(
                &translation::text(program.domain, source.notice),
                &[&source.uri()],
            )),
        );
    }
    dialog
}

/// The heading of the legal notice of `upstream`, the project `program`
/// ports: its name and the release followed, `GNOME Calculator 51.1`, or
/// for a commit followed its name and the day it was committed (the
/// rulebook, R23.12). Only the sentence is translated for now: the day is
/// written as the manifest declares it, ISO 8601's `2026-12-03`, until it
/// moves to the kit's writer of a civil day (roadmap M22.682).
#[must_use]
fn heading(program: &Program, upstream: &Upstream) -> String {
    match upstream.point {
        Point::Release(release) => format!("{} {release}", upstream.title),
        Point::Development(day) => atomos_gettext::filled(
            &translation::message(program.domain, &translation::DEVELOPMENT_VERSION),
            &[upstream.title, day],
        ),
    }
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

/// What a bug report needs of `program`: the exact atomos it is -- its
/// version, the commit it was built from and that commit's day, as every
/// atomos program says them -- the toolkit's versions and the app's
/// identifier; no path, no name, nothing of the person's.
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

#[cfg(test)]
mod tests {
    //! The version the dialog shows, without GTK: what it holds and what it
    //! leaves to the debug info; the heading of the upstream it ports; and
    //! the libraries it credits.

    use atomos_attribution::{Licence, Origin, Point, Upstream};
    use atomos_version::VERSION;

    use super::heading;
    use crate::label::Label;
    use crate::program::{self, Keyboard, Library, NAMES, Program, WindowState};

    /// A program of a domain no catalogue is installed for: its messages
    /// are their source text.
    const UNTRANSLATED: Program = Program {
        identifier: atomos_namespace::name!("KitUnitTest"),
        name: "Kit Unit Test",
        summary: "Tests the kit",
        about: Label::new("_About Kit Unit Test"),
        domain: "atomos-kit-unit-test",
        stylesheet: "",
        licence: Licence::Apache20,
        origin: Origin {
            upstream: RELEASED,
            copyright: "Copyright The Upstream Authors",
            authors: &[],
        },
        sources: &[],
        manual: "desktop/kit-unit-test",
        preferences: None,
        close: program::CLOSE_WINDOW,
        keys: &[],
        keyboard: Keyboard::Application,
        window_state: WindowState::Settings,
        command_line: &LINE,
    };

    /// The test program's command line: the program alone, with `--help`
    /// and `--version`.
    static LINE: atomos_arguments::Program = atomos_arguments::Program {
        root: &ROOT,
        usage: atomos_arguments::USAGE.status,
        exits: &[
            &atomos_arguments::SUCCESS,
            &atomos_arguments::FAILURE,
            &atomos_arguments::USAGE,
        ],
    };

    /// The command line's root: the program.
    static ROOT: atomos_arguments::Command = atomos_arguments::Command {
        exits: &[
            &atomos_arguments::SUCCESS,
            &atomos_arguments::FAILURE,
            &atomos_arguments::USAGE,
        ],
        ..atomos_arguments::Command::named(
            "atomos-kit-unit-test",
            "a program of the kit's unit tests",
        )
    };

    /// An upstream followed at a release.
    const RELEASED: Upstream = Upstream {
        title: "Upstream",
        point: Point::Release("1.0"),
        licence: Licence::Gpl2OrLater,
    };

    #[test]
    fn an_app_s_libraries_are_the_packages_the_table_declares_each_named() {
        // Requirement: the about dialog credits the libraries an app links
        // beyond the toolkit as atomos's table of programs declares them,
        // the one fact (roadmap M22.298), each by its name. Technique:
        // equivalence classes. Oracle: the Calculator's manifest (GMP,
        // GtkSourceView, MPC, MPFR) and decision 0106.
        let name = |library: &Library| (library.name, library.package);
        assert_eq!(
            program::libraries(atomos_namespace::name!("Calculator"))
                .iter()
                .map(name)
                .collect::<Vec<_>>(),
            [
                ("GMP", "libgmp10"),
                ("GtkSourceView", "libgtksourceview-5-0"),
                ("MPC", "libmpc3"),
                ("MPFR", "libmpfr6"),
            ]
        );
        // An app of no package beyond the toolkit, and an identifier the
        // table does not have: none.
        assert_eq!(program::libraries(atomos_namespace::name!("Weather")), []);
        assert_eq!(program::libraries(atomos_namespace::name!("KitTest")), []);
    }

    #[test]
    fn an_upstream_followed_at_a_commit_is_headed_by_its_day_and_never_its_digits() {
        // Verifies: R23.12 (the point an upstream is followed at, in one of
        // two forms; the brief aboutorigin, extending the owner's word of
        // 2026-12-21, no commit beside the app's version). Technique:
        // partition, a release and a commit followed, in a domain of no
        // catalogue, so the source text. Oracle: specification.
        let developed = Upstream {
            point: Point::Development("2026-12-03"),
            ..RELEASED
        };
        assert_eq!(
            (
                heading(&UNTRANSLATED, &developed),
                heading(&UNTRANSLATED, &RELEASED)
            ),
            (
                "Upstream, development version of 2026-12-03".to_owned(),
                "Upstream 1.0".to_owned()
            )
        );
    }

    #[test]
    fn every_package_the_table_declares_has_its_name() {
        // Requirement: every library an app of the table links is credited
        // by its name, never by its package alone. Technique: exhaustive
        // over the table. Oracle: NAMES.
        let declared: std::collections::BTreeSet<&str> = atomos_programs::PROGRAMS
            .iter()
            .flat_map(|program| program.packages.iter().copied())
            .collect();
        let named: std::collections::BTreeSet<&str> =
            NAMES.iter().map(|library| library.package).collect();
        assert_eq!(declared, named);
    }

    #[test]
    fn the_version_shown_is_the_release_alone_and_the_commit_is_left_to_the_debug_info() {
        // Dotted numbers, as a release is named: no commit, no "-dirty",
        // no day, no brackets.
        assert_ne!(VERSION, "");
        assert!(
            VERSION
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())),
            "{VERSION}"
        );
        assert_eq!(VERSION.split('.').count(), 3, "{VERSION}");
        // The same release every atomos program states, before its commit.
        assert!(
            atomos_version::STATED.starts_with(&format!("{VERSION} (")),
            "{}",
            atomos_version::STATED
        );
    }
}
