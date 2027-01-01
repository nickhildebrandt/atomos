// SPDX-License-Identifier: Apache-2.0

//! The writer held to update-mime-database, shared-mime-info's own: the
//! machine's definitions compiled by both, and what the two wrote equal by
//! every lookup -- not byte for byte, as update-mime-database lays its
//! strings in the order of a hash table's and so no two of its runs need
//! agree on where a string stands. The caches, each read back by atomos's
//! reader, hold the same aliases, parents, globs -- of one pattern in the
//! order each cache's tree lays them, the order a tie is broken by, whose
//! answers GIO gives in tests/gio.rs --, magic, root elements and icons -- the
//! list of types update-mime-database writes names none, a defect of its
//! own --; update-mime-database writes a document for each type atomos
//! defines, element for element atomos's; and the volumes' `treemagic`
//! and the list of `types`, which it orders wholly, byte for byte (CONTRIBUTING.md §7, a reference
//! implementation as the oracle).

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// The namespaces the documents are compared in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Space {
    /// shared-mime-info's.
    Mime,
    /// XML's own, of `xml:lang`.
    Xml,
    /// None: an attribute's without a prefix.
    None,
    /// Any other: an element of another vocabulary the definitions hold.
    Other,
}

impl atomos_xml::Spaces for Space {
    fn named(namespace: Option<&[u8]>) -> Self {
        match namespace {
            Some(b"http://www.freedesktop.org/standards/shared-mime-info") => Self::Mime,
            Some(b"http://www.w3.org/XML/1998/namespace") => Self::Xml,
            Some(_) => Self::Other,
            None => Self::None,
        }
    }
}

/// A document read and put in the form both writers mean alike: without
/// the places and the comments, the text trimmed, and without the elements
/// of other vocabularies, which atomos does not copy (the crate's
/// [`atomos_mime::compiled`]).
fn element(document: &[u8], path: &str) -> atomos_xml::Element<Space> {
    let bounds = atomos_xml::Bounds {
        bytes: 1024 * 1024,
        depth: 8,
        elements: 10_000,
        attributes: 16,
        declarations: 16,
        text: 64 * 1024,
        namespaces: 16,
        definitions: 0,
    };
    let mut element = atomos_xml::read::<Space>(document, &bounds)
        .unwrap_or_else(|error| panic!("{path}: {}", atomos_error::said(&error)));
    plain(&mut element);
    element
}

/// `element` and those inside it without their places and comments, their
/// text trimmed, and without the elements of other vocabularies.
fn plain(element: &mut atomos_xml::Element<Space>) {
    element.at = atomos_text_location::Location::default();
    element.comment = None;
    element.text = element.text.trim().to_owned();
    element.children.retain(|child| child.space != Space::Other);
    for child in &mut element.children {
        plain(child);
    }
}

/// Every file below `directory`, by its path from there, but the packages'.
fn written(directory: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut open = vec![directory.to_path_buf()];
    while let Some(place) = open.pop() {
        for entry in std::fs::read_dir(&place)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        {
            let path = entry
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .path();
            let name = path
                .strip_prefix(directory)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .to_string_lossy()
                .into_owned();
            if path.is_dir() {
                if name != "packages" {
                    open.push(path);
                }
            } else {
                let contents = std::fs::read(&path)
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
                files.insert(name, contents);
            }
        }
    }
    files
}

/// Verifies: decision 0393, the writer writes what update-mime-database
/// writes, by every lookup. Technique: the machine's whole definitions.
/// Oracle: update-mime-database's database, read back.
#[test]
#[ignore = "an oracle: needs update-mime-database and shared-mime-info's definitions, and the mechanism stage runs it"]
fn update_mime_database_writes_what_atomos_writes_by_every_lookup() {
    let packages = common::packages();
    let ours_directory = common::directory("mime-ours-");
    let (ours, files, _) = common::compiled(&packages, ours_directory.path());
    let theirs_directory = common::directory("mime-theirs-");
    let mime = theirs_directory.path().join("mime");
    let definitions = mime.join("packages");
    std::fs::create_dir_all(&definitions)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for (name, contents) in &packages {
        std::fs::write(definitions.join(name), contents)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    let status = atomos_testkit::run::command("update-mime-database")
        .env("PKGSYSTEM_ENABLE_FSYNC", "0")
        .arg(&mime)
        .status()
        .unwrap_or_else(|error| panic!("update-mime-database: {}", atomos_error::said(&error)));
    assert!(
        status.success(),
        "update-mime-database compiled the definitions"
    );
    let theirs_files = written(&mime);
    let theirs = atomos_mime::read(&theirs_files["mime.cache"])
        .unwrap_or_else(|error| panic!("their cache: {}", atomos_error::said(&error)));
    let theirs = &theirs;
    let ours = &ours;

    assert_eq!(
        ours.aliases().collect::<Vec<_>>(),
        theirs.aliases().collect::<Vec<_>>(),
        "aliases"
    );
    assert_eq!(ours.globs(), theirs.globs(), "globs");
    assert_eq!(ours.magic(), theirs.magic(), "magic");
    assert_eq!(
        ours.root_types().collect::<Vec<_>>(),
        theirs.root_types().collect::<Vec<_>>(),
        "root elements"
    );
    // update-mime-database looks each type's string up with the line feed
    // its `types` file writes after it (its add_type, which both share), and
    // finds none: its list names every type at offset 0, the empty string
    // the header's first byte ends. Atomos's names each; the types are held
    // by the documents, one a type, below.
    assert_eq!(
        theirs.types().collect::<Vec<_>>(),
        [""],
        "their list names no type"
    );
    for mime_type in ours.types() {
        assert_eq!(
            ours.parents(mime_type),
            theirs.parents(mime_type),
            "{mime_type}'s parents"
        );
        assert_eq!(
            ours.icon(mime_type),
            theirs.icon(mime_type),
            "{mime_type}'s icon"
        );
        assert_eq!(
            ours.generic_icon(mime_type),
            theirs.generic_icon(mime_type),
            "{mime_type}'s generic icon"
        );
    }

    let documents = |files: &BTreeMap<String, Vec<u8>>| -> BTreeSet<String> {
        files
            .keys()
            .filter(|path| {
                path.contains('/')
                    && Path::new(path)
                        .extension()
                        .is_some_and(|extension| extension == "xml")
            })
            .cloned()
            .collect()
    };
    let (our_documents, their_documents) = (documents(&files), documents(&theirs_files));
    assert_eq!(our_documents, their_documents, "the types' documents");
    assert_eq!(
        ours.types()
            .map(atomos_mime::document)
            .collect::<BTreeSet<_>>(),
        their_documents,
        "a document for each type"
    );
    // The volumes' tree magic, in update-mime-database's text form, which
    // it orders wholly: byte for byte.
    assert_eq!(
        String::from_utf8_lossy(&files["treemagic"]),
        String::from_utf8_lossy(&theirs_files["treemagic"]),
        "treemagic"
    );
    assert_eq!(
        String::from_utf8_lossy(&files["types"]),
        String::from_utf8_lossy(&theirs_files["types"]),
        "types"
    );
    for path in &our_documents {
        assert_eq!(
            element(&files[path], path),
            element(&theirs_files[path], path),
            "{path}"
        );
    }
}
