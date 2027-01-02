// SPDX-License-Identifier: Apache-2.0

//! The icon pack (decision 0393, `atomos-icon-pack`): `cargo xtask build
//! generated icons` writes it from the symbolic icons of the icon theme the
//! images ship and of atomos's own applications; `cargo xtask icons update
//! --release <RELEASE> --sha256 <SHA256>` takes a release of the theme into
//! the tree.
//!
//! **The theme.** The Adwaita icon theme's release lies in
//! `crates/atomos-icon-pack/theme/` as its tarball holds it: its symbolic
//! icons, its licence, and `release.tsv`, which names the release by its
//! tarball's SHA-256 as GNOME publishes it and every file taken by its
//! own. Before a file is read it is held to its digest, and every file of
//! the theme's directory to a line of the record: what the pack is drawn
//! from is the release, byte for byte. An icon drawn for right to left
//! alone, its name's variant `-rtl` (`go-next-rtl-symbolic`,
//! `go-next-symbolic-rtl`), is not taken: the desktop's interface runs left
//! to right in each language it speaks (D-20261227-2016), and the pack's
//! lookup asks for no such variant. The release's links are lines of
//! the record, never links in the tree. A member of the tarball whose path
//! leaves its directory is refused, and nothing is written.
//!
//! **Atomos's own icons.** Every symbolic icon -- an SVG whose name ends
//! in `-symbolic`, as GTK takes it -- under an `icons` directory of a
//! crate's `data/`. An application's full-colour icons stay in its crate
//! and are no part of the shared pack (the coordinator's ruling of
//! 2026-12-27; drawing them is block 02-uiiconpack2's). A name the theme
//! holds too is the theme's: GTK finds an application's icons after the
//! theme's, and one pack serves every application. An application's icon
//! of such a name drawn otherwise than the theme's is refused, unless
//! [`LEFT_TO_THE_THEME`] says it is shown as the theme's.
//!
//! **What an icon becomes.** Its outlines ([`symbolic`]), read by atomos's
//! one XML reader and its one reader of path data into its one geometry;
//! nothing of the SVG is read at run time. A
//! group of an icon left out for lying wholly off its canvas is said in
//! [`LEFT_OUT`], beside the pack.

mod symbolic;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_archive_decoder::{Bounds, Decoder, PRESET_MEMORY};
use atomos_archive_methods::Xz;
use atomos_icon_pack::{Icon, IconPack};
use atomos_output::Output;

/// The pack, from the workspace's root.
pub(crate) const PACK: &str = "crates/atomos-icon-pack/data/icons.pack";

/// The groups left out of the pack's icons for lying wholly off their
/// canvas, each by its file and place, from the workspace's root.
pub(crate) const LEFT_OUT: &str = "crates/atomos-icon-pack/data/left-out.tsv";

/// The theme's release, from the workspace's root.
pub(crate) const THEME: &str = "crates/atomos-icon-pack/theme";

/// The record of the release, in [`THEME`].
pub(crate) const RECORD: &str = "release.tsv";

/// The directory of the workspace's crates, from its root.
const CRATES: &str = "crates";

/// The crate whose theme is no application's icons.
const OWN_CRATE: &str = "atomos-icon-pack";

/// The directory of a release's tarball taken, beneath the theme's own:
/// its symbolic icons.
const TAKEN: &str = "Adwaita/symbolic/";

/// The ends of the name of an icon drawn for right to left alone, which is
/// not taken (the module's documentation): `-rtl` after its name, before
/// or after its style's `-symbolic`.
const RIGHT_TO_LEFT: [&str; 2] = ["-rtl-symbolic.svg", "-symbolic-rtl.svg"];

/// The release's licence and the text of the licence atomos takes it
/// under, the LGPL, version 3, taken beside its icons (its section 4).
const LICENCES: [&str; 2] = ["COPYING", "COPYING_LGPL"];

/// The most a release's tarball may be: Adwaita 48.1's is 4.5 MB.
const MOST_ARCHIVE: u64 = 64 << 20;

/// The most it may unpack to: 48.1's is 23 MB.
const MOST_UNPACKED: u64 = 512 << 20;

/// The most one file taken may be: 48.1's largest icon is 44 kB.
const MOST_FILE: u64 = 4 << 20;

atomos_error::error! {
    /// Why the pack was not written or a release not taken in.
    #[derive(Debug)]
    pub(crate) enum Error {
        /// A file could not be read or written.
        #[error("{doing} {path} failed", path = path.display())]
        File {
            /// What was being done.
            doing: &'static str,
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A line of the record is out of its form.
        #[error("{THEME}/{RECORD} line {line} is not a release, a file or a link of the release")]
        Record {
            /// The line, from one.
            line: usize,
        },
        /// A file of the theme is not the release's.
        #[error(
            "{THEME}/{path} is not the release's file: its SHA-256 is not the one {RECORD} records; \
             take the release in again with `cargo xtask icons update`"
        )]
        Digest {
            /// The file, from the theme's directory.
            path: String,
        },
        /// A file of the theme's directory the record does not name, or a
        /// file it names that is not there.
        #[error("{THEME}/{path} {why}")]
        Unrecorded {
            /// The file, from the theme's directory.
            path: String,
            /// Which.
            why: &'static str,
        },
        /// The tarball could not be fetched.
        #[error("{url} could not be fetched")]
        Unfetched {
            /// Where from.
            url: String,
            /// Why.
            #[source]
            source: atomos_engine::upstream::Unfetched,
        },
        /// The tarball is not the release published.
        #[error(
            "{tarball} is not the release: its SHA-256 is {found}, and the digest given is {given}"
        )]
        Release {
            /// The tarball.
            tarball: String,
            /// Its SHA-256.
            found: String,
            /// The SHA-256 given.
            given: String,
        },
        /// The tarball could not be unpacked.
        #[error("{tarball} could not be unpacked")]
        Unpacked {
            /// The tarball.
            tarball: String,
            /// Why.
            #[source]
            source: atomos_archive_read::tar::Error,
        },
        /// The tarball holds no icon of the theme.
        #[error("{0} holds no icon of the Adwaita theme")]
        Empty(String),
        /// A member of the tarball whose path leaves the directory it is
        /// written into.
        #[error("{tarball} holds {path}, whose path leaves the release's directory")]
        Outside {
            /// The tarball.
            tarball: String,
            /// The member's path.
            path: String,
        },
        /// An SVG holds what this reader does not read.
        #[error("{path} cannot be drawn as {kind} icon: {why}", path = path.display())]
        Undrawable {
            /// The file.
            path: PathBuf,
            /// A symbolic or a full-colour.
            kind: &'static str,
            /// What of it.
            why: String,
        },
        /// An application's icon the theme holds by its name too, drawn
        /// otherwise, and not said to be left to the theme.
        #[error(
            "{path} is the icon `{name}`, which the theme holds drawn otherwise and GTK finds first: \
             rename it, or say in LEFT_TO_THE_THEME that the theme's is shown", path = path.display()
        )]
        Shadowed {
            /// The name.
            name: String,
            /// The application's file.
            path: PathBuf,
        },
        /// Two applications name one icon each, drawn differently.
        #[error("{first} and {second} are both the icon `{name}`, drawn differently", first = first.display(), second = second.display())]
        Twice {
            /// The name.
            name: String,
            /// One file.
            first: PathBuf,
            /// The other.
            second: PathBuf,
        },
        /// Icons that cannot be drawn, each with why.
        #[error("{} icon(s) cannot be drawn:\n{}", .0.len(), said(.0))]
        Refused(Vec<Error>),
        /// The pack could not be written.
        #[error("the icon pack could not be written")]
        Unwritable(#[from] atomos_icon_pack::Unwritable),
    }
}

/// Each of `errors`, said whole, one a line.
fn said(errors: &[Error]) -> String {
    errors
        .iter()
        .map(|error| format!("- {}", atomos_error::said(error)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The pack, written from the symbolic icons of the theme and the
/// applications of the workspace at `root`, and the list of the groups
/// left out of them ([`LEFT_OUT`]).
///
/// # Errors
///
/// [`Error`]: a file of the theme that is not the release's, an icon that
/// cannot be drawn, two applications' icons of one name, an application's
/// icon of a name the theme holds drawn otherwise.
pub(crate) fn pack(root: &Path) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mut pack = IconPack::default();
    let mut left_out = String::from(LEFT_OUT_HEAD);
    let theme = theme(root)?;
    // Every icon that cannot be drawn is said, all at once.
    let mut refused = Vec::new();
    let mut draw = |name: String, path: &Path, refused: &mut Vec<Error>| -> Result<(), Error> {
        if let Some(outlines) = kept(symbolic::outlines(&read(path)?, path), refused)? {
            let file = path
                .strip_prefix(root)
                .unwrap_or(path)
                .display()
                .to_string();
            for place in &outlines.left_out {
                let _ = writeln!(left_out, "{file}\t{place}");
            }
            pack.icons.insert(name, Icon::Symbolic(outlines.icon));
        }
        Ok(())
    };
    for (name, path) in &theme {
        draw(name.clone(), path, &mut refused)?;
    }
    for (name, path) in own(root)? {
        if let Some(theirs) = theme.get(&name) {
            // The theme's, as GTK finds it first: an icon of an application
            // drawn otherwise is left to the theme only where it is said.
            if read(theirs)? != read(&path)? && !LEFT_TO_THE_THEME.contains(&name.as_str()) {
                return Err(Error::Shadowed { name, path });
            }
            continue;
        }
        draw(name, &path, &mut refused)?;
    }
    if !refused.is_empty() {
        return Err(Error::Refused(refused));
    }
    Ok((atomos_icon_pack::write(&pack)?, left_out.into_bytes()))
}

/// The head of [`LEFT_OUT`]: what it is, and its mark.
const LEFT_OUT_HEAD: &str = "# Each group left out of an icon of the pack for lying wholly off the \
                             icon's canvas: its file, and the place of its start tag.\n# \
                             @generated by `cargo xtask build generated icons`.\n";

/// `drawn`'s icon, or `None` with its refusal kept in `refused` where it
/// is an icon that cannot be drawn; any other error.
fn kept<T>(drawn: Result<T, Error>, refused: &mut Vec<Error>) -> Result<Option<T>, Error> {
    match drawn {
        Err(error @ Error::Undrawable { .. }) => {
            refused.push(error);
            Ok(None)
        }
        drawn => drawn.map(Some),
    }
}

/// The icons of an application the theme holds by the same name, drawn
/// otherwise, that are left to the theme: GTK finds the theme's first, so
/// the application shows the theme's today.
///
/// - `alarm-symbolic`: the Clocks' own, GNOME Clocks' alarm; the shell's
///   and the Clocks' alarms show Adwaita's bell.
const LEFT_TO_THE_THEME: [&str; 1] = ["alarm-symbolic"];

/// The theme's symbolic icons by name, each with its file -- for a link,
/// the file it points to -- every file held to the release's record.
fn theme(root: &Path) -> Result<BTreeMap<String, PathBuf>, Error> {
    let directory = root.join(THEME);
    let record = Record::read(&directory)?;
    record.held(&directory)?;
    Ok(record
        .icons()
        .filter_map(|(path, file)| {
            let name = icon_of(path)?;
            Some((name.to_owned(), directory.join(file)))
        })
        .collect())
}

/// The name of a symbolic icon of the theme by its path:
/// `Adwaita/symbolic/<context>/<name>.svg`.
fn icon_of(path: &str) -> Option<&str> {
    let mut parts = path.split('/');
    let (Some("Adwaita"), Some("symbolic"), Some(_context), Some(file), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return None;
    };
    file.strip_suffix(".svg")
}

/// The applications' symbolic icons of the workspace at `root`, by name:
/// every SVG under an `icons` directory of a crate's `data/` whose name
/// ends in `-symbolic`.
fn own(root: &Path) -> Result<BTreeMap<String, PathBuf>, Error> {
    let mut icons: BTreeMap<String, PathBuf> = BTreeMap::new();
    let crates = root.join(CRATES);
    for crate_directory in listed(&crates)? {
        if crate_directory
            .file_name()
            .is_some_and(|name| name == OWN_CRATE)
        {
            continue;
        }
        let mut found = Vec::new();
        svgs(&crate_directory.join("data"), false, &mut found)?;
        for path in found {
            // A name the pack cannot hold is refused as it is written.
            let name = path
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            if !name.ends_with("-symbolic") {
                continue;
            }
            if let Some(first) = icons.get(&name) {
                if read(first)? != read(&path)? {
                    return Err(Error::Twice {
                        name,
                        first: first.clone(),
                        second: path,
                    });
                }
                continue;
            }
            icons.insert(name, path);
        }
    }
    Ok(icons)
}

/// Every SVG beneath `directory` that lies under a directory named
/// `icons` -- `beneath` where `directory` is one or lies under one -- into
/// `found`, in the order of their paths.
fn svgs(directory: &Path, beneath: bool, found: &mut Vec<PathBuf>) -> Result<(), Error> {
    if !directory.is_dir() {
        return Ok(());
    }
    for path in listed(directory)? {
        let under = beneath || directory.file_name().is_some_and(|name| name == "icons");
        if path.is_dir() {
            svgs(&path, under, found)?;
        } else if under && path.extension().is_some_and(|extension| extension == "svg") {
            found.push(path);
        }
    }
    Ok(())
}

/// The entries of `directory`, in the order of their names.
fn listed(directory: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut entries = std::fs::read_dir(directory)
        .map_err(failed("listing", directory))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(failed("listing", directory))?;
    entries.sort();
    Ok(entries)
}

/// The bytes of `path`.
fn read(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(failed("reading", path))
}

/// The error of `doing` to `path` that failed.
fn failed(doing: &'static str, path: &Path) -> impl FnOnce(std::io::Error) -> Error + use<> {
    let path = path.to_owned();
    move |source| Error::File {
        doing,
        path,
        source,
    }
}

/// The record of the release in the theme's directory: the release by
/// its tarball's name and SHA-256, every file taken by its SHA-256, and
/// every link by where it points.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Record {
    /// The tarball's name and its SHA-256.
    release: (String, String),
    /// Each file, from the theme's directory, and its SHA-256.
    files: BTreeMap<String, String>,
    /// Each link, from the theme's directory, and where it points, from
    /// its own directory.
    links: BTreeMap<String, String>,
}

/// The first line of the record: what it is, and its mark.
const RECORD_HEAD: &str = "# The Adwaita icon theme's release the icon pack is drawn from, and every \
                           file and link taken from it.\n# @generated by `cargo xtask icons \
                           update --release <RELEASE> --sha256 <SHA256>`; read by `cargo \
                           xtask build generated icons`, which holds every file to its \
                           SHA-256.\n";

impl Record {
    /// The record in `directory`.
    fn read(directory: &Path) -> Result<Self, Error> {
        let text = String::from_utf8(read(&directory.join(RECORD))?)
            .map_err(|_| Error::Record { line: 1 })?;
        let mut record = Self::default();
        for (number, line) in text.lines().enumerate() {
            if line.starts_with('#') {
                continue;
            }
            let wrong = Error::Record { line: number + 1 };
            let columns: Vec<&str> = line.split('\t').collect();
            match columns.as_slice() {
                ["release", tarball, digest] => {
                    record.release = ((*tarball).to_owned(), (*digest).to_owned());
                }
                ["file", path, digest] => {
                    record
                        .files
                        .insert((*path).to_owned(), (*digest).to_owned());
                }
                ["link", path, target] => {
                    record
                        .links
                        .insert((*path).to_owned(), (*target).to_owned());
                }
                _ => return Err(wrong),
            }
        }
        if record.release.0.is_empty() {
            return Err(Error::Record { line: 1 });
        }
        Ok(record)
    }

    /// The record as its file says it.
    fn text(&self) -> String {
        let mut text = RECORD_HEAD.to_owned();
        let (tarball, digest) = &self.release;
        let _ = writeln!(text, "release\t{tarball}\t{digest}");
        for (path, digest) in &self.files {
            let _ = writeln!(text, "file\t{path}\t{digest}");
        }
        for (path, target) in &self.links {
            let _ = writeln!(text, "link\t{path}\t{target}");
        }
        text
    }

    /// That every file of `directory` but the record is one the record
    /// names, with the SHA-256 it records, every file it names is there,
    /// and every link it names is to one of them.
    fn held(&self, directory: &Path) -> Result<(), Error> {
        let mut present = Vec::new();
        files(directory, directory, &mut present)?;
        for path in &present {
            let Some(digest) = self.files.get(path) else {
                return Err(Error::Unrecorded {
                    path: path.clone(),
                    why: "is no file of the release the record names",
                });
            };
            if sha256(&read(&directory.join(path))?) != *digest {
                return Err(Error::Digest { path: path.clone() });
            }
        }
        if let Some(missing) = self.files.keys().find(|path| !present.contains(path)) {
            return Err(Error::Unrecorded {
                path: missing.clone(),
                why: "is named by the record and is not there",
            });
        }
        // A link is to a file of the release the record holds, never to one
        // it does not hold, nor to a link.
        if let Some((link, _)) = self
            .icons()
            .find(|(_, file)| !self.files.contains_key(file))
        {
            return Err(Error::Unrecorded {
                path: link.to_owned(),
                why: "is a link to no file of the release the record names",
            });
        }
        Ok(())
    }

    /// Every icon's path, from the theme's directory, and the file it is:
    /// itself, or the file a link points to.
    fn icons(&self) -> impl Iterator<Item = (&str, String)> {
        let files = self.files.keys().map(|path| (path.as_str(), path.clone()));
        let links = self.links.iter().filter_map(|(path, target)| {
            let (directory, _) = path.rsplit_once('/')?;
            Some((path.as_str(), resolved(directory, target)))
        });
        files.chain(links)
    }
}

/// `target`, a link's relative path from `directory`, as a path from the
/// theme's directory.
fn resolved(directory: &str, target: &str) -> String {
    let mut parts: Vec<&str> = directory.split('/').collect();
    for part in target.split('/') {
        match part {
            ".." => {
                parts.pop();
            }
            "." | "" => {}
            part => parts.push(part),
        }
    }
    parts.join("/")
}

/// Every file beneath `directory` but the record, by its path from
/// `theme`, into `found`, in the order of their paths.
fn files(theme: &Path, directory: &Path, found: &mut Vec<String>) -> Result<(), Error> {
    for path in listed(directory)? {
        if path.is_dir() {
            files(theme, &path, found)?;
        } else {
            let relative = path
                .strip_prefix(theme)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            if relative != RECORD {
                found.push(relative);
            }
        }
    }
    Ok(())
}

/// The SHA-256 of `bytes`, as hexadecimal.
fn sha256(bytes: &[u8]) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes))
}

/// Where GNOME publishes the theme's releases.
const RELEASES: &str = "https://download.gnome.org/sources/adwaita-icon-theme";

/// The release `version` of the theme, fetched from GNOME by `download` and
/// held to `digest`, the SHA-256 GNOME publishes beside it, taken into the
/// theme's directory of the workspace at `root`: every icon of the
/// directories taken but one for right to left alone ([`RIGHT_TO_LEFT`])
/// and the licence, each file written as the tarball holds it, each link a
/// line of the record, and every file the directory held before that the
/// release does not removed.
///
/// # Errors
///
/// [`Error::Unfetched`] where the tarball cannot be fetched;
/// [`Error::Release`] where it is not the one published; a tarball that
/// does not unpack or holds no icon; a file that cannot be written.
pub(crate) fn update(
    root: &Path,
    (version, digest): (&str, &str),
    download: crate::oracles::Download<'_>,
    output: &Output,
) -> Result<(), Error> {
    let series = version.split('.').next().unwrap_or(version);
    let name = format!("adwaita-icon-theme-{version}.tar.xz");
    let url = format!("{RELEASES}/{series}/{name}");
    let bytes = download(&url, MOST_ARCHIVE).map_err(|source| Error::Unfetched { url, source })?;
    let found = sha256(&bytes);
    if found != digest.to_ascii_lowercase() {
        return Err(Error::Release {
            tarball: name,
            found,
            given: digest.to_owned(),
        });
    }
    let unpacked = |source| Error::Unpacked {
        tarball: name.clone(),
        source,
    };
    let bounds = Bounds {
        expanded_bytes: MOST_UNPACKED,
        memory_bytes: PRESET_MEMORY,
    };
    let mut reader = atomos_archive_read::tar::Reader::new(Decoder::new(
        Xz::default(),
        bytes.as_slice(),
        bounds,
    ));
    let mut record = Record {
        release: (name.clone(), found),
        ..Record::default()
    };
    let mut taken: Vec<(String, Vec<u8>)> = Vec::new();
    while let Some(member) = reader.next_member().map_err(unpacked)? {
        let path = String::from_utf8_lossy(&member.name).into_owned();
        // The release's own directory, then the path beneath it.
        let Some((_, path)) = path.split_once('/') else {
            continue;
        };
        let wanted = LICENCES.contains(&path)
            || (path.starts_with(TAKEN) && !RIGHT_TO_LEFT.iter().any(|end| path.ends_with(end)));
        // A path that leaves the directory would be written outside it.
        if wanted
            && !Path::new(path)
                .components()
                .all(|component| matches!(component, std::path::Component::Normal(_)))
        {
            return Err(Error::Outside {
                tarball: name.clone(),
                path: path.to_owned(),
            });
        }
        match member.kind {
            atomos_archive::tar::Kind::Regular if wanted => {
                let contents = reader.contents(MOST_FILE).map_err(unpacked)?;
                record.files.insert(path.to_owned(), sha256(&contents));
                taken.push((path.to_owned(), contents));
            }
            atomos_archive::tar::Kind::Symlink if wanted => {
                let target = String::from_utf8_lossy(&member.link).into_owned();
                record.links.insert(path.to_owned(), target);
            }
            _ => {}
        }
    }
    if !taken.iter().any(|(path, _)| path.starts_with(TAKEN)) {
        return Err(Error::Empty(name));
    }
    let directory = root.join(THEME);
    let mut before = Vec::new();
    if directory.is_dir() {
        files(&directory, &directory, &mut before)?;
    }
    for stale in before
        .iter()
        .filter(|path| !record.files.contains_key(*path))
    {
        let path = directory.join(stale);
        std::fs::remove_file(&path).map_err(failed("removing", &path))?;
    }
    for (path, contents) in &taken {
        write(&directory.join(path), contents)?;
    }
    write(&directory.join(RECORD), record.text().as_bytes())?;
    output.note(&format!(
        "{THEME}: {} files and {} links of {} taken in",
        record.files.len(),
        record.links.len(),
        record.release.0
    ));
    Ok(())
}

/// `contents` written to `path`, its directory made where it is not.
fn write(path: &Path, contents: &[u8]) -> Result<(), Error> {
    // A path of no parent is a file of the current directory.
    let parent = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent).map_err(failed("writing", path))?;
    std::fs::write(path, contents).map_err(failed("writing", path))
}

#[cfg(test)]
pub(crate) mod tests;
