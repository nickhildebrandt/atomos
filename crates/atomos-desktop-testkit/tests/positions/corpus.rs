// SPDX-License-Identifier: Apache-2.0

//! The strings laid out: a fixed corpus of the goldens' own
//! (`tests/fixtures/positions/<name>.txt`), written once from the apps'
//! catalogues and window tests as they stood when the goldens were made
//! (roadmap M22.462): every message of every app's catalogues -- each crate
//! of the workspace with a `po/` directory, the 15 apps, [`APPS`] -- the
//! template's messages in their original language, English, and every
//! language's translations, each plural form among them, a translation
//! marked fuzzy left out as the C library never hands it over; and the
//! strings the apps' and the kit's window tests give a widget to show beyond
//! them, under [`VISIBLE`].
//!
//! A string is laid out once a language, whichever apps hold it, and at
//! the widths a paragraph of theirs is wrapped at: the rulebook's smallest
//! window ([`atomos_layout::MINIMUM_SIZE`]) and the default
//! width each app's main window named in its interface definition, where it
//! named one; the window tests' strings at the smallest width alone.
//!
//! The corpus is data, not the live catalogues: a message changed in an
//! app changes no golden, so that the goldens hold Pango's layout and
//! nothing else. The live catalogues are compared with the library's own
//! layout where the oracle runs, against Pango in the same run and with no
//! stored file -- uiparagraph2's, the row's open rest until 2027-01-31.
//!
//! **The corpus's form**: a file a name the goldens are frozen under, lines
//! beginning with `#` its comments, and one line a string,
//! `<width>,<width>...<TAB><text>`, the widths in logical pixels and the
//! text escaped as the goldens' `S` records are ([`super::record::escaped`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::record;

/// The name the templates' messages are frozen under: their original, not
/// the `en` catalogue some apps translate them in.
pub(crate) const ORIGINAL: &str = "original";

/// The name the window tests' own strings are frozen under.
pub(crate) const VISIBLE: &str = "visible";

/// The language the originals and the window tests' strings are in, as
/// Pango names it.
const ENGLISH: &str = "en";

/// The language, as Pango names it, of the strings frozen under `name`: a
/// catalogue's own, English for the originals and the window tests'.
pub(crate) fn language(name: &str) -> &str {
    if name == ORIGINAL || name == VISIBLE {
        ENGLISH
    } else {
        name
    }
}

/// Each language's strings, each with the widths it is wrapped at.
pub(crate) type Corpus = BTreeMap<String, BTreeMap<String, BTreeSet<i32>>>;

/// The apps, each a crate of the workspace with a `po/` directory, from
/// this crate's: those whose catalogues the corpus was written from.
/// [`unlisted`] holds the list to the workspace.
const APPS: [&str; 15] = [
    "../atomos-archive-manager",
    "../atomos-calculator",
    "../atomos-camera",
    "../atomos-clocks",
    "../atomos-console",
    "../atomos-document-scanner",
    "../atomos-files",
    "../atomos-greeter",
    "../atomos-polkit-agent",
    "../atomos-shell",
    "../atomos-sound-recorder",
    "../atomos-system-monitor",
    "../atomos-system-settings",
    "../atomos-text-editor",
    "../atomos-weather",
];

/// The crates of the workspace with a `po/` directory that are no app: the
/// libraries with a catalogue of their own, whose catalogues every app
/// binds beside its own (`atomos_programs::CATALOGUE_LIBRARIES`, roadmap
/// M22.352 and M22.628). Their messages came after the corpus was written,
/// and the goldens hold Pango's layout, not the text of the day, so the
/// corpus has none of them; the live catalogues' comparison with the
/// library's own layout reads its catalogue as it reads the apps'. One
/// line each, as there.
const SHARED: [&str; 2] = [
    // The one writer of quantities (CONTRIBUTING §5d rule 55).
    "../atomos-quantity-notation",
    // The desktop's one writer of times (roadmap M22.352).
    "../atomos-time-notation",
];

/// How many crates [`APPS`] and [`SHARED`] list.
pub(crate) const LISTED: usize = APPS.len() + SHARED.len();

/// The directory every crate of the workspace is beneath (§5d rule 2).
const CRATES: &str = "../../crates";

/// The corpus's directory, from this crate's.
const FIXED: &str = "tests/fixtures/positions";

/// A path named from this crate's directory.
fn from_this_crate(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

/// The crates beneath `crates`, by their names, with a catalogue that
/// neither [`APPS`] nor [`SHARED`] lists -- and how many have one.
///
/// A crate is found by its manifest, however deep its place: one read from
/// the workspace's list of members would be lost where that names them by
/// patterns, and a check that finds no catalogue holds nothing.
pub(crate) fn unlisted_in(crates: &Path) -> (Vec<String>, usize) {
    let listed: BTreeSet<&str> = (APPS.iter().chain(&SHARED))
        .filter_map(|path| path.rsplit('/').next())
        .collect();
    let catalogued: Vec<String> = atomos_testkit::workspace::crate_directories(crates)
        .unwrap_or_else(|error| panic!("{}: {}", crates.display(), atomos_error::said(&error)))
        .iter()
        .filter(|directory| directory.join("po").is_dir())
        .filter_map(|directory| Some(directory.file_name()?.to_str()?.to_owned()))
        .collect();
    let count = catalogued.len();
    let unlisted = (catalogued.into_iter())
        .filter(|name| !listed.contains(name.as_str()))
        .collect();
    (unlisted, count)
}

/// The crates of the workspace with a catalogue that neither [`APPS`] nor
/// [`SHARED`] lists: an app the corpus has no strings of, or a catalogue
/// of the desktop nobody decided about -- and how many have one.
pub(crate) fn unlisted() -> (Vec<String>, usize) {
    unlisted_in(&from_this_crate(CRATES))
}

/// The strings of one file of the corpus, `written`, each with its widths;
/// `name` says which in a refusal.
pub(crate) fn strings_in(written: &str, name: &str) -> BTreeMap<String, BTreeSet<i32>> {
    written
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.starts_with('#'))
        .map(|(at, line)| {
            let (widths, text) = line
                .split_once('\t')
                .unwrap_or_else(|| panic!("{name}:{}: no tab after the widths", at + 1));
            let widths = widths
                .split(',')
                .filter(|width| !width.is_empty())
                .map(|width| {
                    width.parse().unwrap_or_else(|error| {
                        panic!("{name}:{}: {}", at + 1, atomos_error::said(&error))
                    })
                })
                .collect();
            (record::unescaped(text), widths)
        })
        .collect()
}

/// The corpus, every file of it by the name it is frozen under.
pub(crate) fn fixed() -> Corpus {
    let directory = from_this_crate(FIXED);
    std::fs::read_dir(&directory)
        .unwrap_or_else(|error| panic!("{}: {}", directory.display(), atomos_error::said(&error)))
        .map(|entry| {
            let path = entry
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .path();
            let name = path
                .file_stem()
                .unwrap_or_else(|| panic!("{} has no name", path.display()))
                .to_string_lossy()
                .into_owned();
            let written = std::fs::read_to_string(&path).unwrap_or_else(|error| {
                panic!("{}: {}", path.display(), atomos_error::said(&error))
            });
            let strings = strings_in(&written, &name);
            (name, strings)
        })
        .collect()
}
