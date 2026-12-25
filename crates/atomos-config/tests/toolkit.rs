// SPDX-License-Identifier: Apache-2.0

//! The translations a desktop session's claims expect of its toolkit
//! (roadmap M12.36), held to the catalogues the toolkit's releases install:
//! the table `data/toolkit-translations.tsv` made again from every MO file
//! of each domain asked under `/usr/share/locale`, as Debian 13's packages
//! of those releases install them -- `msgfmt`'s compilation of each
//! release's `po/<language>.po` -- each read by the one MO reader,
//! `atomos_gettext::mo::read`, and each message's translation named by its
//! SHA-256. The packages are the oracles' pinned ones
//! (`ci/oracles/packages`, decision 0077), laid out by the mechanism stage:
//! their versions are the lock's, and each release a claim names is held to
//! the version of the package that carries its catalogue.
//!
//! `ATOMOS_BLESS=1` writes the table the test makes into the crate's
//! `data/toolkit-translations.tsv`.

mod common;

use atomos_config::expectations::toolkit::{ASKED, COLUMNS, NO_CONTEXT, TRANSLATIONS};

use common::pinned;

/// Where Debian installs the catalogues under a root, a directory a
/// language.
const LOCALE_DIRECTORY: &str = "usr/share/locale";

/// The Debian package that installs each domain's catalogues.
const PACKAGES: [(&str, &str); 6] = [
    ("gtk40", "libgtk-4-common"),
    ("libadwaita", "libadwaita-1-0"),
    ("glib20", "libglib2.0-data"),
    ("gtksourceview-5", "libgtksourceview-5-common"),
    ("libgweather-4.0", "libgweather-4-common"),
    ("libgweather-4.0-locations", "libgweather-4-common"),
];

/// The lock of the oracles' packages, which fixes their versions.
const LOCK_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../ci/oracles/packages.lock"
);

/// The committed table.
const TABLE_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/data/toolkit-translations.tsv");

/// The table's lines before its rows: what it is, and where it comes from
/// -- the committed table's own, which the test does not make.
fn preamble() -> String {
    let mut preamble = String::new();
    for line in TRANSLATIONS
        .lines()
        .take_while(|line| line.starts_with('#'))
    {
        preamble.push_str(line);
        preamble.push('\n');
    }
    preamble
}

/// The package that installs `domain`'s catalogues.
fn package_of(domain: &str) -> &'static str {
    PACKAGES
        .iter()
        .find(|(named, _)| *named == domain)
        .map_or_else(
            || panic!("no package is named for {domain}"),
            |(_, package)| package,
        )
}

/// The upstream release of a Debian version: no epoch, no Debian revision,
/// no repacking (`1:2.0+ds-1~deb13u1` is `2.0`).
fn upstream(version: &str) -> &str {
    let version = version.split_once(':').map_or(version, |(_, rest)| rest);
    version.split(['+', '-', '~']).next().unwrap_or(version)
}

/// The version `lock` pins `package` at.
fn locked<'a>(lock: &'a str, package: &str) -> Option<&'a str> {
    lock.lines().find_map(|line| {
        let mut words = line.split(' ');
        (words.next() == Some("package") && words.next() == Some(package))
            .then(|| words.next())
            .flatten()
    })
}

/// Every release a claim names, held to the version `lock` pins the
/// package of its catalogue at: `GTK 4.18.6` is `libgtk-4-common` 4.18.6.
fn releases_held(lock: &str) -> Vec<String> {
    let mut wrong = Vec::new();
    for asked in ASKED {
        let package = package_of(asked.domain);
        let Some(version) = locked(lock, package) else {
            wrong.push(format!("{package}, {}'s, is not pinned", asked.domain));
            continue;
        };
        let named = asked
            .release
            .rsplit_once(' ')
            .map_or("", |(_, version)| version);
        if named != upstream(version) {
            wrong.push(format!(
                "{} names {}, and {package} is pinned at {version}",
                asked.domain, asked.release
            ));
        }
    }
    wrong
}

/// Verifies: R9.5. Technique: decision-table. Oracle: specification.
#[test]
fn a_release_is_held_to_the_version_its_package_is_pinned_at() {
    // Debian's policy: [epoch:]upstream[-revision]; a repack's +ds and a
    // stable update's ~deb13uN are no part of upstream's release.
    assert_eq!(upstream("4.18.6+ds-2"), "4.18.6");
    assert_eq!(upstream("1.7.6-1~deb13u1"), "1.7.6");
    assert_eq!(upstream("1:9.20.30-1~deb13u1"), "9.20.30");
    assert_eq!(upstream("5.16.0"), "5.16.0");
    let line = |package: &str, version: &str| format!("package {package} {version} all\n");
    let mut lock: String = PACKAGES
        .iter()
        .map(|(domain, package)| {
            let release = ASKED
                .iter()
                .find(|asked| asked.domain == *domain)
                .map_or("", |asked| asked.release);
            let version = release.rsplit_once(' ').map_or("", |(_, version)| version);
            line(package, &format!("{version}-1~deb13u1"))
        })
        .collect();
    assert_eq!(releases_held(&lock), Vec::<String>::new());
    // A point release moved GLib on, and the claims still name the old one.
    lock = lock.replace("libglib2.0-data 2.84.4", "libglib2.0-data 2.84.5");
    assert_eq!(
        releases_held(&lock),
        ["glib20 names GLib 2.84.4, and libglib2.0-data is pinned at 2.84.5-1~deb13u1"]
    );
    // A package left out of the pins.
    lock = lock.replace("package libgtksourceview-5-common", "package other");
    assert_eq!(
        releases_held(&lock),
        [
            "libgtksourceview-5-common, gtksourceview-5's, is not pinned",
            "glib20 names GLib 2.84.4, and libglib2.0-data is pinned at 2.84.5-1~deb13u1"
        ]
    );
}

/// Verifies: R9.5. Technique: exhaustive. Oracle: reference.
#[test]
#[ignore = "an oracle: needs Debian 13's catalogues, pinned, and the mechanism stage runs it"]
fn the_table_is_the_installed_catalogues_translations() {
    let lock = std::fs::read_to_string(LOCK_PATH)
        .unwrap_or_else(|error| panic!("{LOCK_PATH}: {}", atomos_error::said(&error)));
    let wrong = releases_held(&lock);
    assert!(
        wrong.is_empty(),
        "the releases the claims name: {}",
        wrong.join("; ")
    );
    let directory = pinned().join(LOCALE_DIRECTORY);
    let directory = directory.as_path();
    for (domain, package) in PACKAGES {
        let german = directory.join(format!("de/LC_MESSAGES/{domain}.mo"));
        assert!(
            german.is_file(),
            "{} is not in the pinned root: name {package} in ci/oracles/packages",
            german.display()
        );
    }
    let mut languages: Vec<String> = std::fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("{}: {}", directory.display(), atomos_error::said(&error)))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| {
                    panic!("{}: {}", directory.display(), atomos_error::said(&error))
                })
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    languages.sort();
    let mut made = preamble();
    made.push_str(&COLUMNS.join("\t"));
    made.push('\n');
    for asked in ASKED {
        for language in &languages {
            let path = directory.join(format!("{language}/LC_MESSAGES/{}.mo", asked.domain));
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let catalogue = atomos_gettext::mo::read(&bytes).unwrap_or_else(|error| {
                panic!("{}: {}", path.display(), atomos_error::said(&error))
            });
            let Some(translation) = catalogue
                .find(asked.context, asked.identifier)
                .and_then(|entry| entry.translations.first())
            else {
                continue;
            };
            let digest = hex::encode(atomos_cryptography::digest::sha256(translation.as_bytes()));
            made.push_str(
                &[
                    asked.domain,
                    asked.context.unwrap_or(NO_CONTEXT),
                    asked.identifier,
                    language,
                    &digest,
                ]
                .join("\t"),
            );
            made.push('\n');
        }
    }
    if std::env::var_os("ATOMOS_BLESS").is_some() {
        std::fs::write(TABLE_PATH, &made)
            .unwrap_or_else(|error| panic!("{TABLE_PATH}: {}", atomos_error::said(&error)));
    }
    assert!(
        TRANSLATIONS == made,
        "data/toolkit-translations.tsv is not what the catalogues under {} make; \
         ATOMOS_BLESS=1 writes it",
        directory.display()
    );
    // GTK 4.18.6's po/de.po: "Pick a File" is "Eine Datei waehlen", its
    // umlaut written out.
    let german = atomos_config::expectations::toolkit::rows()
        .into_iter()
        .find(|row| row.identifier == "Pick a File" && row.language == "de")
        .unwrap_or_else(|| panic!("the German title"));
    assert_eq!(
        german.sha256,
        hex::encode(atomos_cryptography::digest::sha256(
            "Eine Datei w\u{e4}hlen".as_bytes()
        ))
    );
}
