// SPDX-License-Identifier: Apache-2.0

//! A desktop session's toolkit speaks its person's language (roadmap
//! M12.36, decision 0105, the rulebook's R9.5): the file dialog, the About
//! pages and the names of the keys a shortcut is written with are GTK's,
//! libadwaita's and GLib's own messages, translated by their own catalogues,
//! and every app of the desktop shows them. Claimed on the running machine
//! (Q-465): for each catalogue the desktop's toolkit loads, the messages
//! [`ASKED`] of it are looked up as the C library looks them up for the
//! configuration's `locale` -- the directories
//! [`atomos_gettext::locale::Locale::lookup_order`] names, the most particular first, a
//! message missing from one looked for in the next -- and each is the
//! translation its upstream release gives it.
//!
//! **Which translation is expected** is the upstream release's, at the
//! version the image carries ([`Asked::release`]): its `po/<language>.po`,
//! compiled as `msgfmt` compiles it. The table of them, [`TRANSLATIONS`],
//! names each by its SHA-256 -- every language each release translates the
//! message into -- and is made by the oracle test
//! `the_table_is_the_installed_catalogues_translations` of
//! `tests/toolkit.rs` from the catalogues the release's packages install,
//! read by `atomos_gettext::mo::read`. A digest, not the text: what is
//! claimed is that the machine's catalogue says what the release says,
//! which the digest tells exactly, and the text -- each a translator's,
//! under its project's licence (LGPL-2.1-or-later, libgweather's
//! GPL-2.0-or-later), in a hundred languages and scripts -- stays in the
//! catalogues it belongs to. The machine's answer shows the text it found.
//!
//! **Where a claim is made:** a machine with a desktop session that lays
//! the catalogue, whose locale's lookup order reaches a language the
//! release translates the message into. GTK's, libadwaita's and GLib's
//! every desktop lays, with the toolkit every app links; GtkSourceView's
//! and libgweather's only where an application the desktop carries
//! installs their package ([`APPLICATION_CATALOGUES`]), as each app's own
//! libraries are installed only where it is chosen (roadmap M22.298) -- the
//! desktop of the Settings alone claims neither. `C` and POSIX's locales
//! claim none, which look nowhere, and `en_US` none, as GTK's `en`
//! catalogue translates none of the messages asked and no other release
//! has one, while `en_GB` is translated. Each catalogue is one claim,
//! `desktop:translated/<domain>`, its messages together; its breaker moves
//! every catalogue of the domain on the locale's way aside, under `/run`,
//! and back -- the first alone would leave a fallback that translates the
//! same (`pt_BR`'s and `pt`'s GLib say "Unnamed" alike).

use atomos_programs::Program;

use super::{Breaker, Check, Expectation, Level, Origin, Translated};

/// A message of a toolkit's catalogue a desktop session's claims ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asked {
    /// The catalogue's gettext domain: `gtk40`.
    pub domain: &'static str,
    /// The upstream release the image carries, whose translation is
    /// expected: `GTK 4.18.6`.
    pub release: &'static str,
    /// The message's context (`msgctxt`), where it has one.
    pub context: Option<&'static str>,
    /// The message (`msgid`), as the release's source writes it.
    pub identifier: &'static str,
    /// Where a person sees it.
    pub shown: &'static str,
}

/// The messages asked: two of GTK's -- the file dialog's title and the
/// name of the key `Ctrl` as a shortcut is written with it -- two of the
/// About page's sections, libadwaita's, one of GtkSourceView's editor, one
/// of GLib's, and one of each of libgweather's catalogues, the conditions'
/// and the places'. The releases are Debian 13's, which the desktop is
/// built of today (`libgtk-4-common` 4.18.6, `libadwaita-1-0` 1.7.6,
/// `libglib2.0-data` 2.84.4, `libgtksourceview-5-common` 5.16.0,
/// `libgweather-4-common` 4.4.4).
pub const ASKED: [Asked; 9] = [
    Asked {
        domain: "gtk40",
        release: "GTK 4.18.6",
        context: None,
        identifier: "Pick a File",
        shown: "the title of the file dialog that opens a file (gtkfiledialog.c)",
    },
    Asked {
        domain: "gtk40",
        release: "GTK 4.18.6",
        context: Some("keyboard label"),
        identifier: "Ctrl",
        shown: "the Control key in a shortcut's name (gtkaccelgroup.c)",
    },
    Asked {
        domain: "libadwaita",
        release: "libadwaita 1.7.6",
        context: None,
        identifier: "Credits",
        shown: "the section of an app's About page that names who made it (adw-about-dialog.ui)",
    },
    Asked {
        domain: "libadwaita",
        release: "libadwaita 1.7.6",
        context: None,
        identifier: "Legal",
        shown: "the section of an app's About page that holds its licence (adw-about-dialog.ui)",
    },
    Asked {
        domain: "gtksourceview-5",
        release: "GtkSourceView 5.16.0",
        context: None,
        identifier: "C_hange Case",
        shown: "the editor's context menu (gtksourceview.c)",
    },
    Asked {
        domain: "glib20",
        release: "GLib 2.84.4",
        context: None,
        identifier: "Unnamed",
        shown: "an application without a name, as GIO names it (gdesktopappinfo.c)",
    },
    Asked {
        domain: "libgweather-4.0",
        release: "libgweather 4.4.4",
        context: None,
        identifier: "Clear sky",
        shown: "the Weather's condition (gweather-info.c)",
    },
    Asked {
        domain: "libgweather-4.0-locations",
        release: "libgweather 4.4.4",
        context: None,
        identifier: "Germany",
        shown: "a country's name in the Clocks' and the Weather's places (Locations.xml)",
    },
    Asked {
        domain: "libgweather-4.0-locations",
        release: "libgweather 4.4.4",
        context: None,
        identifier: "Munich",
        shown: "a city's name in the Clocks' and the Weather's places (Locations.xml)",
    },
];

/// The catalogues of [`ASKED`] that are no part of the toolkit every app
/// links, each with the package of an application's
/// ([`Program::packages`]) that lays it, itself or by a package it depends
/// on: GtkSourceView's, which `libgtksourceview-5-0` brings with
/// `libgtksourceview-5-common` (the Calculator's and the Text Editor's),
/// and libgweather's two, `libgweather-4-common`'s (the Clocks' and the
/// Weather's, decision 0108). A desktop claims each only where an
/// application it carries declares the package; every other catalogue
/// asked is the toolkit's, which every desktop lays.
pub const APPLICATION_CATALOGUES: [(&str, &str); 3] = [
    ("gtksourceview-5", "libgtksourceview-5-0"),
    ("libgweather-4.0", "libgweather-4-common"),
    ("libgweather-4.0-locations", "libgweather-4-common"),
];

/// Whether a desktop that carries `carried` lays the catalogue of
/// `domain`: the toolkit's always, an application's where one of `carried`
/// declares its package ([`APPLICATION_CATALOGUES`]).
fn laid(domain: &str, carried: &[&Program]) -> bool {
    APPLICATION_CATALOGUES
        .iter()
        .find(|(catalogue, _)| *catalogue == domain)
        .is_none_or(|(_, package)| {
            carried
                .iter()
                .any(|program| program.packages.contains(package))
        })
}

/// The table of the releases' translations: a line each, the domain, the
/// message's context or `-`, the message, the language whose catalogue
/// translates it, and the SHA-256 of the translation, in hexadecimal;
/// comments after `#`. Made by the oracle test, never by hand.
pub const TRANSLATIONS: &str = include_str!("../../data/toolkit-translations.tsv");

/// The columns of [`TRANSLATIONS`], in their order.
pub const COLUMNS: [&str; 5] = ["domain", "context", "identifier", "language", "sha256"];

/// What a context of none is written as in the table, and on the claims'
/// wire.
pub const NO_CONTEXT: &str = "-";

/// A line of [`TRANSLATIONS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row<'a> {
    /// The domain.
    pub domain: &'a str,
    /// The context, or [`NO_CONTEXT`].
    pub context: &'a str,
    /// The message.
    pub identifier: &'a str,
    /// The language of the catalogue, as its directory names it.
    pub language: &'a str,
    /// The SHA-256 of the translation, in hexadecimal.
    pub sha256: &'a str,
}

/// Every line of [`TRANSLATIONS`] but its comments, each taken apart at its
/// tabs: a line short of a field has it empty, which no claim's digest is.
#[must_use]
pub fn rows() -> Vec<Row<'static>> {
    TRANSLATIONS
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .skip(1)
        .map(|line| {
            let mut fields = line.split('\t');
            let mut next = || fields.next().unwrap_or_default();
            Row {
                domain: next(),
                context: next(),
                identifier: next(),
                language: next(),
                sha256: next(),
            }
        })
        .collect()
}

/// The claims of a desktop session's toolkit for the locale `locale`, from
/// `origin`, on a desktop that carries the programs `carried`: one a
/// catalogue it lays, of each message of it a language of the locale's
/// lookup order translates.
pub(super) fn claims(locale: &str, carried: &[&Program], origin: &Origin) -> Vec<Expectation> {
    // The configuration's check read the locale's name already.
    let order = atomos_gettext::locale::read(locale)
        .map_or_else(|_| Vec::new(), |locale| locale.lookup_order());
    let rows = rows();
    let mut out: Vec<Expectation> = Vec::new();
    let mut domains: Vec<&str> = Vec::new();
    for asked in &ASKED {
        if !domains.contains(&asked.domain) && laid(asked.domain, carried) {
            domains.push(asked.domain);
        }
    }
    for domain in domains {
        // Each message with the row of the language it is found in first.
        let mut found: Vec<(&Asked, &Row<'_>)> = Vec::new();
        for asked in ASKED.iter().filter(|asked| asked.domain == domain) {
            let context = asked.context.unwrap_or(NO_CONTEXT);
            let first = order.iter().find_map(|language| {
                rows.iter().find(|row| {
                    row.domain == domain
                        && row.context == context
                        && row.identifier == asked.identifier
                        && row.language == language
                })
            });
            if let Some(row) = first {
                found.push((asked, row));
            }
        }
        let Some(&(asked, _)) = found.first() else {
            continue;
        };
        // Every catalogue of the domain on the locale's way that the
        // release has: moved aside, no catalogue is left to answer, as a
        // fallback that translates alike would.
        let (breaks, mends): (Vec<String>, Vec<String>) = order
            .iter()
            .filter(|language| {
                rows.iter()
                    .any(|row| row.domain == domain && row.language == language.as_str())
            })
            .map(|language| {
                let file = format!("/usr/share/locale/{language}/LC_MESSAGES/{domain}.mo");
                let aside = format!("/run/atomos-broken-{language}-{domain}.mo");
                (format!("mv {file} {aside}"), format!("mv {aside} {file}"))
            })
            .unzip();
        out.push(Expectation {
            breaker: Breaker::Commands {
                breaks: breaks.join(" && "),
                mends: mends.join(" && "),
                outcome: atomos_test_world::answer::Outcome::Otherwise,
            },
            id: format!("desktop:translated/{domain}"),
            level: Level::Two,
            origin: origin.clone(),
            check: Check::Translated {
                domain: domain.to_owned(),
                release: asked.release.to_owned(),
                locale: locale.to_owned(),
                messages: found
                    .iter()
                    .map(|(asked, row)| Translated {
                        context: asked.context.map(str::to_owned),
                        identifier: asked.identifier.to_owned(),
                        sha256: row.sha256.to_owned(),
                    })
                    .collect(),
            },
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{APPLICATION_CATALOGUES, ASKED, COLUMNS, NO_CONTEXT, TRANSLATIONS, rows};

    /// Verifies: R9.5. Technique: exhaustive. Oracle: invariant.
    #[test]
    fn the_table_is_read_whole_and_names_only_messages_asked() {
        // Every line of five fields, a digest of 64 hexadecimal digits,
        // and each of a message asked, in the release's domain.
        let header = TRANSLATIONS
            .lines()
            .find(|line| !line.starts_with('#'))
            .unwrap_or_default();
        assert_eq!(header, COLUMNS.join("\t"));
        let rows = rows();
        assert!(rows.len() > 500, "{} rows", rows.len());
        for row in &rows {
            assert_eq!(row.sha256.len(), 64, "{row:?}");
            assert!(
                row.sha256.bytes().all(|digit| digit.is_ascii_hexdigit()),
                "{row:?}"
            );
            assert!(
                ASKED.iter().any(|asked| asked.domain == row.domain
                    && asked.context.unwrap_or(NO_CONTEXT) == row.context
                    && asked.identifier == row.identifier),
                "{row:?}"
            );
        }
        // Every message asked has its German translation: the language of
        // the QEMU test's machine.
        for asked in ASKED {
            assert!(
                rows.iter().any(|row| row.identifier == asked.identifier
                    && row.domain == asked.domain
                    && row.language == "de"),
                "{asked:?}"
            );
            assert_ne!(asked.context, Some(NO_CONTEXT));
        }
    }

    /// Verifies: R9.5. Technique: exhaustive. Oracle: invariant.
    #[test]
    fn every_application_s_catalogue_is_asked_and_laid_by_a_package_of_the_table() {
        // A catalogue no message is asked of, or a package no program of
        // the table declares, would leave a claim made nowhere.
        for (domain, package) in APPLICATION_CATALOGUES {
            assert!(ASKED.iter().any(|asked| asked.domain == domain), "{domain}");
            assert!(
                atomos_programs::PROGRAMS
                    .iter()
                    .any(|program| program.packages.contains(&package)),
                "{domain}: {package}"
            );
        }
    }
}
