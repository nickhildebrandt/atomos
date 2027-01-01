// SPDX-License-Identifier: Apache-2.0

//! An app's translations: compiled for a test that shows it in a language,
//! and held to the rulebook (R9.4 and R9.5) by one test every app makes.
//!
//! The harness's process has its messages in a locale of its own,
//! [`display::LOCALE`] (the C library translates nothing in `C.UTF-8`). A
//! test shows an app in a language by compiling that language's PO file
//! into the MO file of a directory of its own, as that locale's catalogue
//! of the app's domain, and binding the domain to the directory; the
//! language's plural rule comes with the catalogue. Binding a domain again
//! makes the C library read its catalogue again, so one process shows an
//! app in one language after another.
//!
//! An app's `tests/translations.rs` makes its [`Template`] from its sources
//! as `xgettext` would make it -- its interface definitions, the kit's
//! messages, its model's and its program's own, its desktop entry, metainfo
//! and settings schema, in the order it names them -- and reads its `po/`
//! directory against it as [`Catalogues`]: the template `<domain>.pot` the
//! sources make, every language's catalogue `<language>.po` holding
//! exactly the template's messages in the canonical form `atomos_gettext`
//! writes, each translation ending in an ellipsis only where its message
//! does (R23.6), the messages new in the port listed in `untranslated.tsv`
//! in the template's order, `LINGUAS` naming exactly the desktop's
//! languages ([`atomos_gettext::languages`]), no catalogue of another, and
//! each of them translating every message the list does not name. Each
//! check says what breaks it, one finding each, so that a test asserts the
//! list empty. A note -- the comment a source gives
//! a message for its translator -- is a line of the template's for each of
//! its lines, trimmed, as `xgettext` writes it, wherever it comes from.
//!
//! The template is a golden file, held to the one the sources make by the
//! workspace's one compare-or-bless ([`atomos_testkit::golden`]).
//! `ATOMOS_BLESS=1` ([`atomos_testkit::golden::Mode::Bless`]) writes the
//! template, merges every catalogue with it and writes `LINGUAS` from the
//! desktop's one list, each file only where it is not already what is
//! written; `untranslated.tsv` is written by hand, and grows only by
//! messages new in the port (R9.5).

mod catalogues;
mod template;
pub(crate) mod xml;

use std::io;
use std::path::{Path, PathBuf};

use tempfile::TempDir;

use crate::display;

pub use catalogues::Catalogues;
pub use template::{Menu, Template};

atomos_error::error! {
    /// What went wrong reading an app's translations or their sources.
    #[derive(Debug)]
    pub enum Error {
        /// A file or a directory could not be read.
        #[error("{path} could not be read", path = path.display())]
        Unreadable {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: io::Error,
        },
        /// The PO file is not one.
        #[error("{path} is no PO file the catalogue reader takes", path = path.display())]
        Catalogue {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: atomos_gettext::Error,
        },
        /// A file or a directory could not be written.
        #[error("{path} could not be written", path = path.display())]
        Unwritten {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: io::Error,
        },
        /// A file blessing writes -- the template, a merged catalogue or
        /// `LINGUAS` -- could not be read or written by the workspace's one
        /// compare-or-bless.
        #[error(transparent)]
        Golden(#[from] atomos_testkit::golden::Error),
        /// A catalogue's name is no language's: its stem is not UTF-8.
        #[error("{path}: the name is not UTF-8", path = path.display())]
        Name {
            /// The file.
            path: PathBuf,
        },
        /// A desktop entry the Desktop Entry Specification does not allow.
        #[error("{path} is no desktop entry the template is made of", path = path.display())]
        Entry {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: atomos_desktop_entry::entry::Error,
        },
        /// An XML source is one `atomos-xml` refuses; it says where and why.
        #[error("{path}, a source the template is made of", path = path.display())]
        Markup {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: atomos_xml::Error,
        },
        /// An element is marked translatable with a value neither `xgettext`
        /// nor GtkBuilder reads.
        #[error(
            "{path}: <{element}> is translatable={value:?}; write \"yes\" or \"no\", the values xgettext and GtkBuilder both read", path = path.display()
        )]
        Translatable {
            /// The file.
            path: PathBuf,
            /// The element's name.
            element: String,
            /// The value.
            value: String,
        },
        /// An element that is a message holds an element, markup the template
        /// does not take.
        #[error(
            "{path}: <{element}> is a message and holds an element, markup the template does not take", path = path.display()
        )]
        Nested {
            /// The file.
            path: PathBuf,
            /// The element's name.
            element: String,
        },
        /// A settings schema's default is marked translated.
        #[error("{path}: a translated default (l10n) is a message the template does not take", path = path.display())]
        LocalisedDefault {
            /// The file.
            path: PathBuf,
        },
        /// A message is empty.
        #[error(
            "{origin}: an empty message is the catalogue's header, and gettext gives the header for it"
        )]
        Empty {
            /// The source.
            origin: String,
        },
        /// A message is said with two plurals.
        #[error("{origin}: {message} is said with two plurals")]
        Plurals {
            /// The source.
            origin: String,
            /// The message, as a person finds it.
            message: String,
        },
        /// Items a program adds in code are said of a menu no interface
        /// definition read before names.
        #[error("{origin}: no menu of the interface definitions read is named {identifier}")]
        Menu {
            /// The source.
            origin: String,
            /// The menu's identifier, as the items name it.
            identifier: String,
        },
        /// An item a program adds in code is no message of the template.
        #[error("{origin}: {message} is no message of the template, whose catalogues translate it")]
        Unknown {
            /// The source.
            origin: String,
            /// The message, as a person finds it.
            message: String,
        },
        /// A list of messages names one twice.
        #[error("{origin}: {message} is listed twice; list each message once")]
        Repeated {
            /// The source.
            origin: String,
            /// The message, as a person finds it.
            message: String,
        },
        /// A program writes again a message the kit writes: the kit's is the
        /// one written definition (CONTRIBUTING's Q-339), which every app says
        /// alike.
        #[error(
            "{origin}: {message} is the kit's message, written again: use atomos_desktop_kit::translation's"
        )]
        Kits {
            /// The source.
            origin: String,
            /// The message, as a person finds it.
            message: String,
        },
        /// A row of the list of untranslated messages has not three columns.
        #[error("{path} line {line}: a row has three columns, context, identifier and why", path = path.display())]
        Columns {
            /// The list.
            path: PathBuf,
            /// The line, counted from one.
            line: usize,
        },
        /// A row of the list of untranslated messages names no message, or
        /// does not say why.
        #[error("{path} line {line}: a row names its message and says why", path = path.display())]
        Unexplained {
            /// The list.
            path: PathBuf,
            /// The line, counted from one.
            line: usize,
        },
        /// A column of the list of untranslated messages has a backslash that
        /// is no escape of the list's.
        #[error(
            "{path} line {line}: a backslash before {following} is no escape of the list, which writes \\t, \\n and \\\\", path = path.display()
        )]
        Escape {
            /// The list.
            path: PathBuf,
            /// The line, counted from one.
            line: usize,
            /// What follows the backslash.
            following: String,
        },
    }
}

/// The comment that marks a file the blessing writes as generated
/// (C-GENERATED-1, `ci/generated.tsv`): the command that writes it again,
/// for the app whose translation domain -- its package -- is `domain`,
/// and what it is written `from`. The template and `LINGUAS` both take a
/// comment, which `msgfmt` and `xgettext` read past, so each says what it
/// is in its first lines.
pub(crate) fn generated_mark(domain: &str, from: &str) -> String {
    format!(
        "# @generated by `cargo xtask build golden --package {domain} --test translations` from \
         {from}: bless it again, never edit it\n"
    )
}

/// A PO file's catalogue, read.
///
/// # Errors
///
/// When the file cannot be read or is no PO file.
pub fn read(path: &Path) -> Result<atomos_gettext::Catalogue, Error> {
    let written = std::fs::read(path).map_err(unreadable(path))?;
    atomos_gettext::read(&written).map_err(|source| Error::Catalogue {
        path: path.to_owned(),
        source,
    })
}

/// The list of the languages that ship, in an app's `po/` directory.
const LINGUAS: &str = "LINGUAS";

/// The languages an app ships: those its `po/LINGUAS` in `directory`
/// names, in its order, as the one reader of the list reads it
/// ([`atomos_gettext::languages::listed`]) -- for the catalogues' check
/// and for a window test that shows the app in each.
///
/// # Errors
///
/// When the list cannot be read.
pub fn shipped(directory: &Path) -> Result<Vec<String>, Error> {
    let path = directory.join(LINGUAS);
    let written = std::fs::read_to_string(&path).map_err(unreadable(&path))?;
    Ok(atomos_gettext::languages::listed(&written)
        .into_iter()
        .map(str::to_owned)
        .collect())
}

/// The `po/` directory of atomos's one writer of quantities, whose domain
/// the kit binds beside every app's (CONTRIBUTING §5d rule 55).
const QUANTITIES_PO: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../atomos-quantity-notation/po"
);

/// A directory to bind a domain to, made under `under` -- an integration
/// test's `CARGO_TARGET_TMPDIR` (§5d rule 31) -- holding a PO file compiled
/// as the catalogue of the domain in [`display::LOCALE`]; and beside it,
/// as an app's installed catalogues have it, the catalogue of the same
/// language of atomos's one writer of quantities, where it has one, so
/// that a test in a language writes its sizes and shares in it too.
///
/// # Errors
///
/// When a PO file cannot be read, or the directory cannot be written.
pub fn compiled(po: &Path, domain: &str, under: &Path) -> Result<TempDir, Error> {
    let directory = compiled_from(&read(po)?, domain, under)?;
    let quantities = po
        .file_name()
        .map(|name| Path::new(QUANTITIES_PO).join(name))
        .filter(|quantities| quantities.exists() && domain != atomos_quantity_notation::DOMAIN);
    if let Some(quantities) = quantities {
        let messages = directory.path().join(display::LOCALE).join("LC_MESSAGES");
        let mo = messages.join(format!("{}.mo", atomos_quantity_notation::DOMAIN));
        std::fs::write(&mo, read(&quantities)?.mo()).map_err(unwritten(&mo))?;
    }
    Ok(directory)
}

/// [`compiled`], of a catalogue already read or made: a pseudo-locale's,
/// made from the app's template ([`crate::pseudolocale`]), which no
/// language of the writer of quantities is beside.
///
/// # Errors
///
/// When the directory cannot be written.
pub fn compiled_from(
    catalogue: &atomos_gettext::Catalogue,
    domain: &str,
    under: &Path,
) -> Result<TempDir, Error> {
    let directory = tempfile::Builder::new()
        .prefix("locale-")
        .tempdir_in(under)
        .map_err(unwritten(under))?;
    let messages = directory.path().join(display::LOCALE).join("LC_MESSAGES");
    std::fs::create_dir_all(&messages).map_err(unwritten(&messages))?;
    let mo = messages.join(format!("{domain}.mo"));
    std::fs::write(&mo, catalogue.mo()).map_err(unwritten(&mo))?;
    Ok(directory)
}

/// A message as a person finds it: its identifier quoted, and its context.
fn named(context: Option<&str>, identifier: &str) -> String {
    match context {
        Some(context) => format!("{identifier:?} (context {context:?})"),
        None => format!("{identifier:?}"),
    }
}

/// The lines of a comment, each trimmed, the empty ones left out: a note's
/// lines, as `xgettext` writes them.
fn note_lines(comment: &str) -> Vec<String> {
    comment
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The paths of the files of `directory` whose extension is `extension`,
/// in the order of their names.
///
/// # Errors
///
/// When the directory cannot be listed.
pub(crate) fn files(directory: &Path, extension: &str) -> Result<Vec<PathBuf>, Error> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(directory).map_err(unreadable(directory))? {
        paths.push(entry.map_err(unreadable(directory))?.path());
    }
    Ok(listed(paths, extension))
}

/// Of a directory's `entries`, in the order the listing gave them, those
/// whose extension is `extension`, in the order of their names: the same
/// in every order a listing may give (CONTRIBUTING §5d rule 41).
fn listed(mut entries: Vec<PathBuf>, extension: &str) -> Vec<PathBuf> {
    entries.retain(|path| path.extension().is_some_and(|found| found == extension));
    entries.sort();
    entries
}

/// What a failure to read `path` is.
fn unreadable(path: &Path) -> impl FnOnce(io::Error) -> Error {
    let path = path.to_owned();
    move |source| Error::Unreadable { path, source }
}

/// What a failure to write `path` is.
fn unwritten(path: &Path) -> impl FnOnce(io::Error) -> Error {
    let path = path.to_owned();
    move |source| Error::Unwritten { path, source }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use proptest::prelude::*;

    use super::{listed, note_lines};

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn what_a_listing_gives_is_the_same_in_every_order(
            entries in Just(
                ["b.ui", "a.ui", "c.po", "a.ui~", "z.ui", "ui", "d.UI"]
                    .map(PathBuf::from)
                    .to_vec()
            )
            .prop_shuffle()
        ) {
            prop_assert_eq!(
                listed(entries, "ui"),
                ["a.ui", "b.ui", "z.ui"].map(PathBuf::from).to_vec()
            );
        }
    }

    #[test]
    fn a_note_is_a_line_for_each_line_written_trimmed() {
        assert_eq!(
            note_lines("  One line.\n\n\t Another.  \n"),
            ["One line.", "Another."]
        );
        assert_eq!(note_lines(" \n "), Vec::<String>::new());
    }
}
