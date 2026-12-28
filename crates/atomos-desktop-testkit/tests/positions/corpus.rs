// SPDX-License-Identifier: Apache-2.0

//! The strings laid out: every message of every app's catalogues -- each
//! crate of the workspace with a `po/` directory, the 15 apps, [`APPS`] -- the
//! template's messages in their original language, English, and every
//! language's translations, each plural form among them; and the strings
//! the apps' and the kit's window tests show beyond them, read from the
//! tests themselves ([`visible`]).
//!
//! A string is laid out once a language, whichever apps hold it, and at
//! the widths a paragraph of theirs is wrapped at: the rulebook's smallest
//! window ([`atomos_desktop_kit::layout::MINIMUM_WIDTH`]) and the default
//! width each app's main window names in its interface definition
//! (`data/ui/window.ui`'s `default-width`), where it names one: the
//! Calculator and the Text Editor set theirs in code, by the view and by
//! what the person kept, and are wrapped at the smallest width alone. A
//! translation marked fuzzy is none: the C library is never handed it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_desktop_kit::layout::MINIMUM_WIDTH;
use atomos_desktop_testkit::translations;
use atomos_xml::{Bounds, Spaces};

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

/// The namespaces an interface definition's elements are told apart by:
/// GtkBuilder's format has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Unnamed;

impl Spaces for Unnamed {
    fn named(_: Option<&[u8]>) -> Self {
        Self
    }
}

/// What an interface definition may make the reader hold: the apps' own
/// files, bounded far beyond the largest of them.
const BOUNDS: Bounds = Bounds {
    bytes: 4 * 1024 * 1024,
    depth: 64,
    elements: 65_536,
    attributes: 64,
    declarations: 16,
    text: 64 * 1024,
};

/// The apps, each a crate of the workspace with a `po/` directory, from
/// this crate's: each named, so that a change to one runs this target
/// again (M0.27). [`unlisted`] holds the list to the workspace.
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

/// The kit, whose window tests show strings of their own.
const KIT: &str = "../atomos-desktop-kit";

/// The workspace's manifest, which lists its crates.
const WORKSPACE: &str = "../../Cargo.toml";

/// A path named from this crate's directory.
fn from_this_crate(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

/// Every app's directory.
fn apps() -> Vec<PathBuf> {
    APPS.iter().map(|app| from_this_crate(app)).collect()
}

/// The crates of a workspace's manifest, by their directories under
/// `crates/`, with a catalogue -- `has_catalogue` says which -- that
/// [`APPS`] does not list.
pub(crate) fn unlisted_in(manifest: &str, has_catalogue: impl Fn(&str) -> bool) -> Vec<String> {
    manifest
        .lines()
        .map(str::trim)
        .skip_while(|line| *line != "members = [")
        .skip(1)
        .take_while(|line| *line != "]")
        .filter_map(|line| {
            line.trim_end_matches(',')
                .trim_matches('"')
                .strip_prefix("crates/")
        })
        .filter(|directory| has_catalogue(directory))
        .filter(|directory| !APPS.contains(&format!("../{directory}").as_str()))
        .map(str::to_owned)
        .collect()
}

/// The crates of the workspace with a catalogue that [`APPS`] does not
/// list. A crate added is a change to the workspace's manifest, which runs
/// every crate's tests, this target's too.
pub(crate) fn unlisted() -> Vec<String> {
    let path = from_this_crate(WORKSPACE);
    let manifest = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    unlisted_in(&manifest, |directory| {
        from_this_crate(&format!("../{directory}/po")).is_dir()
    })
}

/// The default width `app`'s main window names, where it names one.
fn default_width(app: &Path) -> Option<i32> {
    let path = app.join("data/ui/window.ui");
    let written = std::fs::read(&path).ok()?;
    let root = atomos_xml::read::<Unnamed>(&written, &BOUNDS)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    let mut open = vec![&root];
    while let Some(element) = open.pop() {
        let named = element
            .attributes
            .iter()
            .any(|attribute| attribute.name == "name" && attribute.value == "default-width");
        if element.name == "property" && named {
            return Some(element.text.trim().parse().unwrap_or_else(|error| {
                panic!("{}: {}", path.display(), atomos_error::said(&error))
            }));
        }
        open.extend(element.children.iter().rev());
    }
    None
}

/// Adds `text` to `language`'s strings, wrapped at `widths`.
fn add(corpus: &mut Corpus, language: &str, text: &str, widths: &BTreeSet<i32>) {
    if text.is_empty() {
        return;
    }
    corpus
        .entry(language.to_owned())
        .or_default()
        .entry(text.to_owned())
        .or_default()
        .extend(widths);
}

/// Every app's messages and translations, by language.
pub(crate) fn catalogues() -> Corpus {
    let mut corpus = Corpus::new();
    for app in apps() {
        let widths: BTreeSet<i32> = std::iter::once(MINIMUM_WIDTH)
            .chain(default_width(&app))
            .collect();
        let po = app.join("po");
        let mut files: Vec<PathBuf> = std::fs::read_dir(&po)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .map(|entry| {
                entry
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                    .path()
            })
            .filter(|file| {
                file.extension()
                    .is_some_and(|kind| kind == "po" || kind == "pot")
            })
            .collect();
        files.sort();
        for file in files {
            let catalogue = translations::read(&file)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let template = file.extension().is_some_and(|kind| kind == "pot");
            let language = if template {
                ORIGINAL.to_owned()
            } else {
                file.file_stem()
                    .unwrap_or_else(|| panic!("{} has no name", file.display()))
                    .to_string_lossy()
                    .into_owned()
            };
            for entry in catalogue
                .entries
                .iter()
                .filter(|entry| !entry.identifier.is_empty())
            {
                if template {
                    add(&mut corpus, &language, &entry.identifier, &widths);
                    if let Some(plural) = &entry.plural {
                        add(&mut corpus, &language, plural, &widths);
                    }
                } else if !entry.fuzzy {
                    for form in &entry.translations {
                        add(&mut corpus, &language, form, &widths);
                    }
                }
            }
        }
    }
    corpus
}

/// The methods by which a window test gives a widget a text to show.
const SHOWN_BY: [&str; 6] = [
    "set_text",
    "insert_text",
    "set_label",
    "set_title",
    "set_subtitle",
    "set_placeholder_text",
];

/// Every Rust file under `directory`, at any depth.
fn sources(directory: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut open = vec![directory.to_owned()];
    while let Some(directory) = open.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries {
            let path = entry
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .path();
            if path.is_dir() {
                open.push(path);
            } else if path.extension().is_some_and(|kind| kind == "rs") {
                found.push(path);
            }
        }
    }
    found
}

/// The literals `source` gives one of [`SHOWN_BY`] first: a string literal
/// without an escape, after the call's parenthesis and any blanks.
fn literals_shown(source: &str) -> Vec<String> {
    let mut found = Vec::new();
    for method in SHOWN_BY {
        let call = format!(".{method}(");
        for (at, _) in source.match_indices(&call) {
            let Some(literal) = source[at + call.len()..].trim_start().strip_prefix('"') else {
                continue;
            };
            let Some(end) = literal.find('"') else {
                continue;
            };
            let text = &literal[..end];
            if !text.is_empty() && !text.contains('\\') {
                found.push(text.to_owned());
            }
        }
    }
    found
}

/// The strings the window tests of the apps and of the kit show beyond the
/// catalogues -- each literal a test gives a widget to show ([`SHOWN_BY`])
/// in their `tests/` -- wrapped at the rulebook's smallest width.
pub(crate) fn visible() -> BTreeMap<String, BTreeSet<i32>> {
    let mut holders = apps();
    holders.push(from_this_crate(KIT));
    holders
        .iter()
        .flat_map(|directory| sources(&directory.join("tests")))
        .flat_map(|path| {
            let source = std::fs::read_to_string(&path).unwrap_or_else(|error| {
                panic!("{}: {}", path.display(), atomos_error::said(&error))
            });
            literals_shown(&source)
        })
        .map(|text| (text, BTreeSet::from([MINIMUM_WIDTH])))
        .collect()
}

/// Writes the fixed corpus once, from the catalogues and the window tests
/// as they stand: a step of its making, never kept.
pub(crate) fn write_fixed() {
    let mut all = catalogues();
    all.insert(VISIBLE.to_owned(), visible());
    let directory = from_this_crate("tests/fixtures/positions");
    std::fs::create_dir_all(&directory)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for (name, strings) in &all {
        let mut text = format!(
            "# The fixed corpus of atomos-desktop-testkit's tests/positions.rs, `{name}`:\n\
             # {} strings, written once from the apps' catalogues and window tests as\n\
             # they stood when the goldens were made (roadmap M22.462). The form is\n\
             # tests/positions/corpus.rs's: the widths a string is wrapped at, a tab,\n\
             # the string escaped as the goldens' `S` records are.\n",
            strings.len()
        );
        for (string, widths) in strings {
            let widths: Vec<String> = widths.iter().map(ToString::to_string).collect();
            text.push_str(&widths.join(","));
            text.push('\t');
            text.push_str(&crate::record::escaped(string));
            text.push('\n');
        }
        std::fs::write(directory.join(format!("{name}.txt")), text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
}
