// SPDX-License-Identifier: Apache-2.0

//! What the positions were laid out in, read from the record
//! `tests/faces.rs` writes from the image's packages
//! ([`super::fonts::recorded`]): the font the session asks for, what
//! fontconfig resolves for three families, and every face with its family.

use std::collections::BTreeSet;
use std::path::PathBuf;

/// A face the positions were laid out with.
#[derive(Debug)]
pub(crate) struct Face {
    /// Its family, the first fontconfig names.
    pub(crate) family: String,
}

/// What the positions were laid out in, as the record says it.
#[derive(Debug)]
pub(crate) struct Image {
    /// The font the session asks for: the override's value of `font-name`
    /// where the image has one, else the schema's default.
    pub(crate) font: String,
    /// Each family asked of fontconfig, with the family of the face it
    /// resolves to.
    pub(crate) resolved: Vec<(String, String)>,
    /// Every face.
    pub(crate) faces: Vec<Face>,
}

/// The pinned environment the image's packages were laid out in, where the
/// mechanism stage names one: an oracle's run.
pub(crate) fn pinned_environment() -> Option<PathBuf> {
    std::env::var_os(atomos_testkit_oracles::oracle::ENVIRONMENT).map(PathBuf::from)
}

/// The value between the first and the last `'` of `line`.
fn quoted(line: &str) -> Option<String> {
    let (_, rest) = line.split_once('\'')?;
    let (value, _) = rest.rsplit_once('\'')?;
    Some(value.to_owned())
}

/// What the record says the positions were laid out in.
pub(crate) fn image() -> Image {
    let path = super::fonts::recorded();
    let written = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)));
    image_from(&written, &path.display().to_string())
}

/// What a record `written` says, from `origin`: each section after a line
/// naming it, each line of a section its fields between tabs.
pub(crate) fn image_from(written: &str, origin: &str) -> Image {
    let mut section = "";
    let mut schema = None;
    let mut overridden = None;
    let mut image = Image {
        font: String::new(),
        resolved: Vec::new(),
        faces: Vec::new(),
    };
    for line in written.lines() {
        if let Some(named) = line.strip_prefix("== ") {
            section = named;
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        match (section, &fields[..]) {
            ("asked", _) if line.starts_with("schema ") => schema = quoted(line),
            ("asked", _) if line.starts_with("override ") && line.contains(":font-name = ") => {
                overridden = quoted(line);
            }
            ("resolved", [family, face, _, _]) => {
                image
                    .resolved
                    .push(((*family).to_owned(), (*face).to_owned()));
            }
            ("faces", [_, family, _]) => image.faces.push(Face {
                family: (*family).to_owned(),
            }),
            ("configuration" | "packages", [_, _]) => {}
            _ => panic!("{origin}: a line its section {section:?} has no form for: {line}"),
        }
    }
    image.font = overridden
        .or(schema)
        .unwrap_or_else(|| panic!("{origin} names no font asked for"));
    image
}

/// The families of the faces.
pub(crate) fn face_families(image: &Image) -> BTreeSet<String> {
    image.faces.iter().map(|face| face.family.clone()).collect()
}
