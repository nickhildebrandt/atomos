// SPDX-License-Identifier: Apache-2.0

//! The product's part of `cargo xtask build generated` and `validate generated`
//! (STD-STRUCT-15, STD-UNI-05): the files generated from the tree by what
//! links the product, written again, or compared and nothing written. The
//! driver (atomos-ci's `generate`) runs the rest -- its own generator, and
//! every test that writes its files -- and hands this program the same
//! request as `__generate build` or `__generate verify`, the names of its
//! own generators with `--driver`. Generators named run alone: `cargo
//! xtask build generated vocabulary`.
//!
//! The files are the rows of `ci/generated.tsv` whose generator is
//! [`COMMAND`] and its name; each name is a generator here or the driver's,
//! and each generator writes exactly the files its rows name -- the one held to the
//! other in both directions before anything is written or compared, so
//! that a file is never written by a generator the registry does not name,
//! nor named by a row no generator writes. Each file opens with the mark
//! `@generated` its generator writes, which the conformance rule
//! C-GENERATED-1 holds to the registry in stage 1; `atomos-manual-build`'s
//! test of this module compares them on the repository in stage 2.
//!
//! - `requirements`: `docs/requirements.md` from its mark to its end, from
//!   `atomos_config::requirements::CONTRIBUTORS` and the rules of
//!   `atomos_hardware::fitness::RULES`;
//! - `build-host`: `docs/building.md` from its mark to its end, from
//!   `atomos_engine::host::REQUIREMENTS`, what a build and a test machine
//!   need;
//! - `vocabulary`: what Vale reads of `manual/terminology.yaml`;
//! - `outcomes`: `docs/cli/standard.md` from its mark to its end, from
//!   `atomos_output`'s one vocabulary of outcomes, the words a person reads
//!   of how a check, a run and a step came out;
//! - `wayland`: the protocols' code, from the XML its pins name;
//! - `every-construct`: the code of the protocols' crate's own protocol of
//!   every construct, which its test `tests/every_construct.rs` compiles;
//! - `s3`: the S3 operations' code, from the model its pins name;
//! - `messages`: the documentation's page of the journal's messages,
//!   `docs/warnings/journal/README.md`, from `atomos_journal::message`
//!   (decision 0256);
//! - `web-protocol`: the browser's seam protocol's Rust and C++, from its
//!   CDDL schema by `atomos-cddl`, each file carrying the schema's FNV-1a
//!   of 128 bits;
//! - `icons`: the icon pack, from the icon theme's release in the tree and
//!   the applications' icons (`crate::icons`).
//!
//! Verifies: STD-STRUCT-15, STD-UNI-05.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The registry of generated files, from the workspace's root.
pub(crate) const REGISTRY: &str = "ci/generated.tsv";

/// The command a row of the registry names for a generator of this
/// module, before the generator's name: the registry's own column, which
/// the driver reads by the same words (atomos-ci's `generate`), and moves
/// with it.
const COMMAND: &str = "cargo xtask build generated ";

atomos_error::error! {
    /// Why the generated files were not written or compared.
    #[derive(Debug)]
    pub(crate) enum Error {
        /// The registry could not be read.
        #[error("{REGISTRY} could not be read")]
        Unread(#[source] std::io::Error),
        /// The registry and the generators disagree.
        #[error("{REGISTRY} and the generators of `cargo xtask build generated` disagree: {}", .0.join("; "))]
        Registry(Vec<String>),
        /// Files are not what their generators write.
        #[error(
            "{} file(s) are not what their generators write: {}; run `cargo xtask build generated`",
            .0.len(),
            .0.join(", ")
        )]
        Differs(Vec<String>),
        /// A generator named that is none.
        #[error("`{0}` is no generator of `cargo xtask build generated`: {known}", .0, known = names())]
        Unknown(String),
        /// The manual's terminology.
        #[error(transparent)]
        Manual(#[from] crate::manual::Error),
        /// The protocols' code.
        #[error(transparent)]
        Wayland(#[from] crate::wayland::Error),
        /// The S3 operations' code.
        #[error("the S3 operations' code is not generated")]
        S3(#[from] atomos_s3_generator::Error),
        /// A protocol's code, from its schema.
        #[error("{0}'s code is not generated from its schema")]
        Protocol(&'static str, #[source] atomos_cddl::Error),
        /// The icon pack.
        #[error(transparent)]
        Icons(#[from] crate::icons::Error),
        /// The requirements page holds no mark where its generated part
        /// begins.
        #[error("{0} holds no line `{1}` its generated part begins with")]
        Unmarked(&'static str, &'static str),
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
    }
}

/// Whole files, each by its path from the workspace's root, made from the
/// workspace at the root given.
type Files = fn(&Path) -> Result<Vec<(String, Vec<u8>)>, Error>;

/// Code made from the protocols' crate at the root given.
type Code = fn(&Path) -> Result<atomos_wayland_scanner::Tree, crate::wayland::Error>;

/// What a generator writes.
#[derive(Clone, Copy)]
enum Writes {
    /// Whole files, as [`Files`] makes them.
    Files(Files),
    /// Code: a directory of the protocols' crate written whole, a file it
    /// holds that is no longer generated removed.
    Code {
        /// The code.
        made: Code,
        /// Its directory, from the protocols' crate.
        directory: &'static str,
    },
}

/// What is asked of the generators.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Asked<'a> {
    /// The generators named; every one where none is.
    pub(crate) named: &'a [String],
    /// The names of the driver's own generators, whose rows are its.
    pub(crate) driver: &'a [String],
}

/// A generator.
struct Generator {
    /// Its name, as `cargo xtask build generated <name>` names it.
    name: &'static str,
    /// What it writes.
    writes: Writes,
}

/// Every generator, by its name.
const GENERATORS: &[Generator] = &[
    Generator {
        name: "requirements",
        writes: Writes::Files(requirements),
    },
    Generator {
        name: "build-host",
        writes: Writes::Files(build_host),
    },
    Generator {
        name: "vocabulary",
        writes: Writes::Files(vocabulary),
    },
    Generator {
        name: "outcomes",
        writes: Writes::Files(outcomes),
    },
    Generator {
        name: "wayland",
        writes: Writes::Code {
            made: protocols_code,
            directory: atomos_wayland_scanner::pins::GENERATED,
        },
    },
    Generator {
        name: "every-construct",
        writes: Writes::Code {
            made: crate::wayland::every_construct,
            directory: crate::wayland::EVERY_CONSTRUCT_CODE,
        },
    },
    Generator {
        name: "s3",
        writes: Writes::Files(s3_code),
    },
    Generator {
        name: "messages",
        writes: Writes::Files(messages),
    },
    Generator {
        name: atomos_cddl::protocols::WEB.name,
        writes: Writes::Files(web_protocol),
    },
    Generator {
        name: "icons",
        writes: Writes::Files(icon_pack),
    },
];

/// The browser's seam protocol's Rust and C++, generated from its schema
/// and the schema's FNV-1a of 128 bits (roadmap M22.701).
fn web_protocol(root: &Path) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let protocol = atomos_cddl::protocols::WEB;
    let path = root.join(protocol.options.schema);
    let text = std::fs::read_to_string(&path).map_err(|source| Error::File {
        doing: "reading",
        path,
        source,
    })?;
    Ok(protocol
        .files(&text)
        .map_err(|refused| Error::Protocol(protocol.name, refused))?
        .into_iter()
        .map(|(path, code)| (path, code.into_bytes()))
        .collect())
}

/// The icon pack, drawn from the symbolic icons of the icon theme and the
/// applications, and the list of the groups left out of them.
fn icon_pack(root: &Path) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let (pack, left_out) = crate::icons::pack(root)?;
    Ok(vec![
        (crate::icons::PACK.to_owned(), pack),
        (crate::icons::LEFT_OUT.to_owned(), left_out),
    ])
}

/// The crate the S3 operations' code is generated into, from the
/// workspace's root.
const S3: &str = "crates/atomos-s3";

/// The S3 operations' code, from the model the pins of `atomos-s3` name.
fn s3_code(root: &Path) -> Result<Vec<(String, Vec<u8>)>, Error> {
    Ok(atomos_s3_generator::regenerated(&root.join(S3))?
        .into_iter()
        .map(|(path, text)| (format!("{S3}/{path}"), text.into_bytes()))
        .collect())
}

/// The documentation's page of the journal's messages, from the one
/// catalogue: written whole, whatever the workspace holds.
#[expect(
    clippy::unnecessary_wraps,
    reason = "a generator of whole files is a `Files`, which returns a Result for the generators that read"
)]
fn messages(_: &Path) -> Result<Vec<(String, Vec<u8>)>, Error> {
    Ok(vec![(
        atomos_journal::message::PAGE.to_owned(),
        atomos_journal::message::page().into_bytes(),
    )])
}

/// The protocols' code, from the XML the pins of the crate at `root` name.
fn protocols_code(root: &Path) -> Result<atomos_wayland_scanner::Tree, crate::wayland::Error> {
    Ok(atomos_wayland_scanner::pins::regenerated(root)?)
}

/// The generators' names, as an error lists them.
fn names() -> String {
    GENERATORS
        .iter()
        .map(|generator| generator.name)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The requirements page, its part before the mark as it is.
const REQUIREMENTS: &str = "docs/requirements.md";

/// `docs/requirements.md`, its generated part from what every contributor
/// adds.
fn requirements(root: &Path) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let path = root.join(REQUIREMENTS);
    let text = std::fs::read_to_string(&path).map_err(|source| Error::File {
        doing: "reading",
        path,
        source,
    })?;
    let page = atomos_config::requirements::page(&text).ok_or(Error::Unmarked(
        REQUIREMENTS,
        atomos_config::requirements::GENERATED,
    ))?;
    Ok(vec![(REQUIREMENTS.to_owned(), page.into_bytes())])
}

/// The page of building atomos, its part before the mark as it is.
const BUILDING: &str = "docs/building.md";

/// `docs/building.md`, its generated part from the one table of what a
/// build and a test machine need (Q-318, M15.54).
fn build_host(root: &Path) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let path = root.join(BUILDING);
    let text = std::fs::read_to_string(&path).map_err(|source| Error::File {
        doing: "reading",
        path,
        source,
    })?;
    let page = atomos_engine::host::page(&text)
        .ok_or(Error::Unmarked(BUILDING, atomos_engine::host::GENERATED))?;
    Ok(vec![(BUILDING.to_owned(), page.into_bytes())])
}

/// The command-line standard, its part before the mark as it is.
const STANDARD: &str = "docs/cli/standard.md";

/// `docs/cli/standard.md`, its generated part from the one vocabulary of
/// outcomes (brief outcomewords, CLI-045).
fn outcomes(root: &Path) -> Result<Vec<(String, Vec<u8>)>, Error> {
    let path = root.join(STANDARD);
    let text = std::fs::read_to_string(&path).map_err(|source| Error::File {
        doing: "reading",
        path,
        source,
    })?;
    let page = atomos_output::vocabulary::page(&text).ok_or(Error::Unmarked(
        STANDARD,
        atomos_output::vocabulary::GENERATED,
    ))?;
    Ok(vec![(STANDARD.to_owned(), page.into_bytes())])
}

/// What Vale reads of the manual's terminology.
fn vocabulary(root: &Path) -> Result<Vec<(String, Vec<u8>)>, Error> {
    Ok(crate::manual::vocabulary(&root.join(MANUAL))?
        .into_iter()
        .map(|(path, text)| (format!("{MANUAL}/{path}"), text.into_bytes()))
        .collect())
}

/// The manual's sources, from the workspace's root.
const MANUAL: &str = "manual";

/// The code's `directory` of the protocols' crate, from the workspace's
/// root.
fn code(directory: &str) -> String {
    format!("{}/{directory}/", crate::wayland::CRATE)
}

/// The generators `named` -- every one where none is -- of those the
/// registry of the workspace at `root` names, in its order: the registry
/// held to [`GENERATORS`] in both directions, and each generator's files
/// to its rows, whichever are named.
fn chosen(root: &Path, asked: Asked<'_>) -> Result<Vec<&'static Generator>, Error> {
    if let Some(unknown) = asked
        .named
        .iter()
        .find(|name| !GENERATORS.iter().any(|known| known.name == name.as_str()))
    {
        return Err(Error::Unknown(unknown.clone()));
    }
    Ok(registered(root, asked.driver)?
        .into_iter()
        .map(|(generator, _)| generator)
        .filter(|generator| {
            asked.named.is_empty() || asked.named.iter().any(|name| name == generator.name)
        })
        .collect())
}

/// The generators the registry of the workspace at `root` names, in its
/// order, each with the paths its rows name -- held to [`GENERATORS`] and
/// the `driver`'s in both directions, and each generator's files to its
/// rows.
///
/// The registry's two first columns alone are read here, as this program
/// may not link the conformance rules' reader (CONTRIBUTING.md §5): a row
/// out of form is the rule C-GENERATED-1's finding in stage 1, before any
/// generator runs.
fn registered(
    root: &Path,
    driver: &[String],
) -> Result<Vec<(&'static Generator, BTreeSet<String>)>, Error> {
    let text = std::fs::read_to_string(root.join(REGISTRY)).map_err(Error::Unread)?;
    let mut rows: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut wrong = Vec::new();
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let mut columns = line.split('\t');
        let (Some(path), Some(generator)) = (columns.next(), columns.next()) else {
            continue;
        };
        let Some(name) = generator.strip_prefix(COMMAND) else {
            continue;
        };
        if GENERATORS.iter().any(|known| known.name == name) {
            rows.entry(name).or_default().insert(path.to_owned());
        } else if !driver.iter().any(|known| known == name) {
            wrong.push(format!("{path} names `{generator}`, which is no generator"));
        }
    }
    let mut found = Vec::new();
    for generator in GENERATORS {
        let Some(paths) = rows.remove(generator.name) else {
            wrong.push(format!("the generator `{}` has no row", generator.name));
            continue;
        };
        let writes: BTreeSet<String> = match generator.writes {
            Writes::Files(made) => made(root)?.into_iter().map(|(path, _)| path).collect(),
            Writes::Code { directory, .. } => BTreeSet::from([code(directory)]),
        };
        for path in writes.symmetric_difference(&paths) {
            wrong.push(if writes.contains(path) {
                format!(
                    "`{COMMAND}{}` writes {path}, which no row names",
                    generator.name
                )
            } else {
                format!("{path}: `{COMMAND}{}` does not write it", generator.name)
            });
        }
        found.push((generator, paths));
    }
    if wrong.is_empty() {
        Ok(found)
    } else {
        Err(Error::Registry(wrong))
    }
}

/// Every file the generators `named` -- every one where none is -- write
/// in the workspace at `root` that is not what its generator writes, by
/// its path from the root -- the protocols' code by each file of it -- in
/// the order of the generators.
///
/// # Errors
///
/// [`Error`]: a name of no generator, a registry that does not agree with
/// the generators, or a generator that fails.
pub(crate) fn differences(root: &Path, asked: Asked<'_>) -> Result<Vec<String>, Error> {
    let mut differing = Vec::new();
    for generator in chosen(root, asked)? {
        match generator.writes {
            Writes::Files(made) => {
                for (path, bytes) in made(root)? {
                    if !is_written(&root.join(&path), &bytes) {
                        differing.push(path);
                    }
                }
            }
            Writes::Code { made, directory } => {
                let crate_root = root.join(crate::wayland::CRATE);
                differing.extend(
                    crate::wayland::differing(&made(&crate_root)?, &crate_root.join(directory))?
                        .iter()
                        .map(|path| format!("{}{}", code(directory), path.display())),
                );
            }
        }
    }
    Ok(differing)
}

/// Whether `path` holds `bytes`: a file, never a link to one.
fn is_written(path: &Path, bytes: &[u8]) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_file())
        && std::fs::read(path).ok().as_deref() == Some(bytes)
}

/// `cargo xtask validate generated`: every file the generators `named` --
/// every one where none is -- write in the workspace at `root` as its
/// generator writes it, nothing written. How many generators were asked.
///
/// # Errors
///
/// [`Error::Differs`] naming each file that is not; [`Error`] for a name
/// of no generator, a registry that does not agree with the generators,
/// or a generator that fails.
pub(crate) fn check(root: &Path, asked: Asked<'_>) -> Result<usize, Error> {
    let differing = differences(root, asked)?;
    if differing.is_empty() {
        Ok(chosen(root, asked)?.len())
    } else {
        Err(Error::Differs(differing))
    }
}

/// `cargo xtask build generated`: every file the generators `named` -- every one
/// where none is -- write in the workspace at `root` written again where it
/// is not what its generator writes, each in place of what was there -- a
/// link replaced, never written through. The files written, by their
/// paths from the root.
///
/// # Errors
///
/// [`Error`]: a name of no generator, a registry that does not agree with
/// the generators, a generator that fails, or a file not written.
pub(crate) fn generate(root: &Path, asked: Asked<'_>) -> Result<Vec<String>, Error> {
    let mut written = Vec::new();
    for generator in chosen(root, asked)? {
        match generator.writes {
            Writes::Files(made) => {
                for (path, bytes) in made(root)? {
                    let at = root.join(&path);
                    if !is_written(&at, &bytes) {
                        replaced(&at, &bytes)?;
                        written.push(path);
                    }
                }
            }
            Writes::Code { made, directory } => {
                let crate_root = root.join(crate::wayland::CRATE);
                let tree = made(&crate_root)?;
                let changed = crate::wayland::written_whole(&tree, &crate_root.join(directory))?;
                written.extend(changed.iter().map(|difference| {
                    format!(
                        "{}{}",
                        code(directory),
                        crate::wayland::path_of(difference).display()
                    )
                }));
            }
        }
    }
    Ok(written)
}

/// `bytes` written to `path`, in place of what is there: a link is
/// removed, never written through, and a directory missing on the way
/// made.
fn replaced(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let failed = |doing| {
        let path = path.to_owned();
        move |source| Error::File {
            doing,
            path,
            source,
        }
    };
    if std::fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_symlink()) {
        std::fs::remove_file(path).map_err(failed("replacing"))?;
    }
    let directory = path.parent().unwrap_or(Path::new(""));
    std::fs::create_dir_all(directory).map_err(failed("making the directory of"))?;
    std::fs::write(path, bytes).map_err(failed("writing"))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use super::{Asked, Error, REGISTRY, check, differences, generate};

    /// What the check of the repository reads, each by its path from the
    /// repository's root and the path to it: named rather than the root,
    /// so that a change to any of them runs the check (M0.27).
    const READS: [(&str, &str); 29] = [
        (
            REGISTRY,
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/generated.tsv"),
        ),
        (
            "docs/requirements.md",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/requirements.md"),
        ),
        (
            "docs/building.md",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/building.md"),
        ),
        (
            "docs/cli/standard.md",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/cli/standard.md"),
        ),
        (
            "manual/terminology.yaml",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../manual/terminology.yaml"),
        ),
        (
            "crates/atomos-web-protocol/protocol.cddl",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-web-protocol/protocol.cddl"
            ),
        ),
        (
            "manual/styles/",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../manual/styles/"),
        ),
        (
            "crates/atomos-wayland-protocols/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-wayland-protocols/"
            ),
        ),
        // The icon pack's inputs: the icon theme's release in
        // atomos-icon-pack and each icons directory of an application's
        // data/, every one of which is named here
        // (`every_icons_directory_of_the_crates_is_read_by_the_check`).
        (
            "crates/atomos-icon-pack/theme/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-icon-pack/theme/"
            ),
        ),
        (
            "crates/atomos-archive-manager/data/icons/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-archive-manager/data/icons/"
            ),
        ),
        (
            "crates/atomos-calculator/data/icons/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-calculator/data/icons/"
            ),
        ),
        (
            "crates/atomos-calculator/data/resources/icons/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-calculator/data/resources/icons/"
            ),
        ),
        (
            "crates/atomos-camera/data/icons/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-camera/data/icons/"
            ),
        ),
        (
            "crates/atomos-clocks/data/icons/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-clocks/data/icons/"
            ),
        ),
        (
            "crates/atomos-clocks/data/resources/icons/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-clocks/data/resources/icons/"
            ),
        ),
        (
            "crates/atomos-console/data/icons/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-console/data/icons/"
            ),
        ),
        (
            "crates/atomos-console/data/resources/icons/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-console/data/resources/icons/"
            ),
        ),
        (
            "crates/atomos-document-scanner/data/icons/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-document-scanner/data/icons/"
            ),
        ),
        (
            "crates/atomos-files/data/icons/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-files/data/icons/"
            ),
        ),
        (
            "crates/atomos-shell/data/resources/icons/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-shell/data/resources/icons/"
            ),
        ),
        (
            "crates/atomos-sound-recorder/data/icons/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-sound-recorder/data/icons/"
            ),
        ),
        (
            "crates/atomos-system-monitor/data/icons/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-system-monitor/data/icons/"
            ),
        ),
        (
            "crates/atomos-system-settings/data/icons/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-system-settings/data/icons/"
            ),
        ),
        (
            "crates/atomos-system-settings/data/resources/icons/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-system-settings/data/resources/icons/"
            ),
        ),
        (
            "crates/atomos-text-editor/data/icons/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-text-editor/data/icons/"
            ),
        ),
        (
            "crates/atomos-weather/data/icons/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-weather/data/icons/"
            ),
        ),
        (
            "crates/atomos-weather/data/resources/icons/",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/atomos-weather/data/resources/icons/"
            ),
        ),
        (
            "docs/warnings/journal/README.md",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../docs/warnings/journal/README.md"
            ),
        ),
        (
            "crates/atomos-s3/",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates/atomos-s3/"),
        ),
    ];

    /// Every icons directory of an application's data/ in the repository
    /// is one the check of the generated files reads, so that a change to
    /// an icon runs it and a change elsewhere does not.
    #[test]
    fn every_icons_directory_of_the_crates_is_read_by_the_check() {
        let mut found = Vec::new();
        for crate_directory in std::fs::read_dir(repository().join("crates")).expect("listed") {
            let data = crate_directory.expect("an entry").path().join("data");
            directories_named_icons(&data, &mut found);
        }
        let named: Vec<&str> = READS.iter().map(|(name, _)| *name).collect();
        let unread: Vec<&String> = found
            .iter()
            .filter(|directory| !named.contains(&directory.as_str()))
            .collect();
        assert!(unread.is_empty(), "{unread:?}");
        assert_eq!(found.len(), 18);
    }

    /// Every directory named `icons` beneath `directory`, by its path from
    /// the repository's root with a slash after it, into `found`.
    fn directories_named_icons(directory: &Path, found: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(directory) else {
            return;
        };
        for entry in entries {
            let path = entry.expect("an entry").path();
            if !path.is_dir() {
                continue;
            }
            if path.file_name().is_some_and(|name| name == "icons") {
                let relative = path.strip_prefix(repository()).expect("in the repository");
                found.push(format!("{}/", relative.display()));
            } else {
                directories_named_icons(&path, found);
            }
        }
    }

    /// The repository's root: the registry's path, its own name taken off
    /// its end.
    fn repository() -> &'static Path {
        let (name, path) = READS[0];
        Path::new(
            path.strip_suffix(name)
                .expect("the registry's path ends with its name"),
        )
    }

    /// The driver's own generators, as `cargo xtask build generated` names
    /// them to this program: its pages of the host's tools and of the
    /// dependency tables, the figures of the development machine's page,
    /// its list of the tests that ask the oracles' pinned environment, and
    /// its file of the tree's pins.
    static DRIVER: std::sync::LazyLock<Vec<String>> = std::sync::LazyLock::new(|| {
        vec![
            "host-tools".to_owned(),
            "dependencies".to_owned(),
            "development-machine".to_owned(),
            "oracles-asked".to_owned(),
            "pins".to_owned(),
        ]
    });

    /// No generator named: every one, the driver's rows its own.
    fn every() -> Asked<'static> {
        Asked {
            named: &[],
            driver: &DRIVER,
        }
    }

    /// The generators `named` alone, the driver's rows its own.
    fn alone(named: &[String]) -> Asked<'_> {
        Asked {
            named,
            driver: &DRIVER,
        }
    }

    /// The registry's rows for every generator, as a workspace of a test's
    /// own writes them.
    const ROWS: &str = "# kind: data\n\
        docs/requirements.md\tcargo xtask build generated requirements\tcrates/atomos-config/src/requirements.rs\tpart: tail\tthe table\n\
        docs/building.md\tcargo xtask build generated build-host\tcrates/atomos-engine/src/host.rs\tpart: tail\tthe machine's requirements\n\
        docs/cli/standard.md\tcargo xtask build generated outcomes\tcrates/atomos-output/src/outcome.rs\tpart: tail\tthe words of outcomes\n\
        manual/styles/config/vocabularies/atomos/accept.txt\tcargo xtask build generated vocabulary\tmanual/terminology.yaml\tthe vocabulary\n\
        manual/styles/atomos/Terminology.yml\tcargo xtask build generated vocabulary\tmanual/terminology.yaml\tthe substitutions\n\
        crates/atomos-wayland-protocols/src/generated/\tcargo xtask build generated wayland\tcrates/atomos-wayland-protocols/protocols/\tthe code\n\
        crates/atomos-wayland-protocols/tests/golden/every-construct/\tcargo xtask build generated every-construct\tcrates/atomos-wayland-protocols/tests/fixtures/\tthe tests' code\n\
        crates/atomos-s3/src/operation/bindings.rs\tcargo xtask build generated s3\tcrates/atomos-s3/model/\tthe bindings\n\
        crates/atomos-s3/src/operation/catalogue.rs\tcargo xtask build generated s3\tcrates/atomos-s3/model/\tthe catalogue\n\
        crates/atomos-s3/src/operation/codes.rs\tcargo xtask build generated s3\tcrates/atomos-s3/model/\tthe codes\n\
        crates/atomos-s3/src/operation/enumerations.rs\tcargo xtask build generated s3\tcrates/atomos-s3/model/\tthe enumerations\n\
        docs/warnings/journal/README.md\tcargo xtask build generated messages\tcrates/atomos-journal/src/message/\tthe page\n\
        crates/atomos-web-protocol/src/generated/mod.rs\tcargo xtask build generated web-protocol\tcrates/atomos-web-protocol/protocol.cddl\tthe seam protocol\n\
        crates/atomos-web-protocol/src/generated/codec/mod.rs\tcargo xtask build generated web-protocol\tcrates/atomos-web-protocol/protocol.cddl\tthe seam protocol\n\
        crates/atomos-web-protocol/src/generated/codec/command.rs\tcargo xtask build generated web-protocol\tcrates/atomos-web-protocol/protocol.cddl\tthe seam protocol\n\
        crates/atomos-web-protocol/src/generated/codec/event.rs\tcargo xtask build generated web-protocol\tcrates/atomos-web-protocol/protocol.cddl\tthe seam protocol\n\
        crates/atomos-web-protocol/src/generated/codec/others.rs\tcargo xtask build generated web-protocol\tcrates/atomos-web-protocol/protocol.cddl\tthe seam protocol\n\
        crates/atomos-web-protocol/src/generated/tests.rs\tcargo xtask build generated web-protocol\tcrates/atomos-web-protocol/protocol.cddl\tthe seam protocol\n\
        engine/web/protocol/protocol.h\tcargo xtask build generated web-protocol\tcrates/atomos-web-protocol/protocol.cddl\tthe seam protocol\n\
        engine/web/protocol/protocol.cc\tcargo xtask build generated web-protocol\tcrates/atomos-web-protocol/protocol.cddl\tthe seam protocol\n\
        engine/web/protocol/protocol_unittest.cc\tcargo xtask build generated web-protocol\tcrates/atomos-web-protocol/protocol.cddl\tthe seam protocol\n\
        crates/atomos-icon-pack/data/icons.pack\tcargo xtask build generated icons\tcrates/atomos-icon-pack/theme/\tunmarked: binary\tthe pack\n\
        crates/atomos-icon-pack/data/left-out.tsv\tcargo xtask build generated icons\tcrates/atomos-icon-pack/theme/\tthe groups left out\n\
        docs/host-tools.md\tcargo xtask build generated host-tools\tci/tools.tsv\tthe page\n\
        crates/a/po/a.pot\tcargo xtask build golden --package a --test translations\tcrates/a/\tthe template\n";

    /// A workspace of a test's own at `root`: every generator's inputs,
    /// and its registry.
    pub(crate) fn workspace(root: &Path) {
        for (name, path) in &READS[1..6] {
            let to = root.join(name);
            std::fs::create_dir_all(to.parent().expect("a directory")).expect("made");
            std::fs::copy(path, to).expect("copied");
        }
        crate::wayland::tests::protocols_crate(&root.join(crate::wayland::CRATE), "9.0.0");
        let (_, s3) = READS[READS.len() - 1];
        let model = root.join(super::S3).join(atomos_s3_generator::pins::MODEL);
        std::fs::create_dir_all(&model).expect("made");
        for entry in std::fs::read_dir(Path::new(s3).join(atomos_s3_generator::pins::MODEL))
            .expect("the model's files listed")
        {
            let from = entry.expect("a file of the model").path();
            std::fs::copy(&from, model.join(from.file_name().expect("a name"))).expect("copied");
        }
        crate::icons::tests::taken_in(root, &crate::icons::tests::members())
            .expect("the icon theme taken in");
        let registry = root.join(REGISTRY);
        std::fs::create_dir_all(registry.parent().expect("a directory")).expect("made");
        std::fs::write(registry, ROWS).expect("written");
    }

    /// The repository's own generated files are what their generators
    /// write: the stage-2 comparison of every row of ci/generated.tsv a
    /// generator of `cargo xtask build generated` writes (class P, its oracle the
    /// generator run now on the inputs the tree holds).
    ///
    /// Verifies: STD-STRUCT-15, STD-UNI-05.
    #[test]
    fn every_generated_file_of_the_repository_is_what_its_generator_writes() {
        let checked = check(repository(), every());
        let generators = checked.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(generators, 10);
    }

    /// State transition: a workspace's files missing, written, then each
    /// changed by hand, a link put in a file's place, and a file the code's
    /// directory holds that is no longer generated -- each found, and
    /// each written back.
    #[test]
    fn a_file_missing_or_changed_is_found_and_written_back_and_then_nothing_is() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root);
        let first = generate(root, every()).expect("generated");
        assert!(
            first.contains(&"manual/styles/atomos/Terminology.yml".to_owned()),
            "{first:?}"
        );
        assert!(
            first
                .iter()
                .any(|path| path.starts_with("crates/atomos-wayland-protocols/src/generated/")),
            "{first:?}"
        );
        assert!(
            first.contains(&"crates/atomos-s3/src/operation/catalogue.rs".to_owned()),
            "{first:?}"
        );
        assert!(
            first.contains(&"docs/warnings/journal/README.md".to_owned()),
            "{first:?}"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("docs/warnings/journal/README.md")).expect("read"),
            atomos_journal::message::page()
        );
        assert_eq!(check(root, every()).expect("as generated"), 10);
        assert_eq!(
            generate(root, every()).expect("nothing to do"),
            Vec::<String>::new()
        );

        let requirements = root.join("docs/requirements.md");
        let mut page = std::fs::read_to_string(&requirements).expect("read");
        page.push_str("| by hand |\n");
        std::fs::write(&requirements, page).expect("written");
        let elsewhere = root.join("elsewhere");
        std::fs::write(&elsewhere, "outside").expect("written");
        let accepted = root.join("manual/styles/config/vocabularies/atomos/accept.txt");
        std::fs::remove_file(&accepted).expect("removed");
        std::os::unix::fs::symlink(&elsewhere, &accepted).expect("linked");
        let extra = root.join("crates/atomos-wayland-protocols/src/generated/extra.rs");
        std::fs::write(&extra, "// not generated\n").expect("written");
        let differing = differences(root, every()).expect("compared");
        assert_eq!(
            differing,
            [
                "docs/requirements.md",
                "manual/styles/config/vocabularies/atomos/accept.txt",
                "crates/atomos-wayland-protocols/src/generated/extra.rs",
            ]
        );
        assert!(matches!(check(root, every()), Err(Error::Differs(found)) if found == differing));
        assert_eq!(generate(root, every()).expect("written back"), differing);
        assert_eq!(
            std::fs::read_to_string(&elsewhere).expect("read"),
            "outside"
        );
        assert!(!extra.exists());
        assert_eq!(check(root, every()).expect("as generated"), 10);
    }

    /// Generators named run alone, and a name of none is refused before
    /// anything is written (partition: one generator named, two, a name
    /// of none).
    #[test]
    fn the_generators_named_run_alone_and_a_name_of_none_is_refused() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root);
        let vocabulary = ["vocabulary".to_owned()];
        assert_eq!(
            generate(root, alone(&vocabulary)).expect("generated"),
            [
                "manual/styles/config/vocabularies/atomos/accept.txt",
                "manual/styles/atomos/Terminology.yml",
            ]
        );
        assert_eq!(check(root, alone(&vocabulary)).expect("as generated"), 1);
        assert!(matches!(check(root, every()), Err(Error::Differs(_))));
        let both = ["wayland".to_owned(), "requirements".to_owned()];
        assert!(
            matches!(check(root, alone(&both)), Err(Error::Differs(found)) if !found.is_empty())
        );
        generate(root, alone(&both)).expect("generated");
        assert_eq!(check(root, alone(&both)).expect("as generated"), 2);
        let refused = generate(root, alone(&["tools".to_owned()])).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "`tools` is no generator of `cargo xtask build generated`: requirements, build-host, \
             vocabulary, outcomes, wayland, every-construct, s3, messages, web-protocol, icons"
        );
    }

    /// The registry and the generators, held to each other (partition: a
    /// row of no generator, a generator with no row, a file a generator
    /// writes that no row names, a row of a file it does not write).
    #[test]
    fn a_registry_that_disagrees_with_the_generators_is_refused_before_anything_is_written() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root);
        let rows = super::tests::ROWS
            .replace(
                "cargo xtask build generated requirements",
                "cargo xtask build generated needs",
            )
            .replace(
                "manual/styles/atomos/Terminology.yml\tcargo xtask build generated vocabulary",
                "manual/styles/atomos/Other.yml\tcargo xtask build generated vocabulary",
            );
        std::fs::write(root.join(REGISTRY), rows).expect("written");
        let refused = generate(root, every()).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "ci/generated.tsv and the generators of `cargo xtask build generated` disagree: \
             docs/requirements.md names `cargo xtask build generated needs`, which is no generator; \
             the generator `requirements` has no row; \
             manual/styles/atomos/Other.yml: `cargo xtask build generated vocabulary` does not write it; \
             `cargo xtask build generated vocabulary` writes manual/styles/atomos/Terminology.yml, which \
             no row names"
        );
        assert!(!root.join("manual/styles").exists(), "nothing written");
        std::fs::remove_file(root.join(REGISTRY)).expect("removed");
        assert!(matches!(check(root, every()), Err(Error::Unread(_))));
    }

    /// A generator's failure is the command's: inputs that are gone, and a
    /// requirements, building or command-line standard's page without its
    /// mark.
    #[test]
    fn a_generator_that_cannot_read_its_inputs_fails_the_command() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root);
        std::fs::write(root.join("docs/requirements.md"), "# Requirements\n").expect("written");
        assert!(matches!(
            check(root, every()),
            Err(Error::Unmarked("docs/requirements.md", _))
        ));
        std::fs::remove_file(root.join("docs/requirements.md")).expect("removed");
        assert!(matches!(
            check(root, every()),
            Err(Error::File {
                doing: "reading",
                ..
            })
        ));
        workspace(root);
        std::fs::write(root.join("docs/building.md"), "# Building atomos\n").expect("written");
        assert!(matches!(
            check(root, every()),
            Err(Error::Unmarked("docs/building.md", _))
        ));
        std::fs::remove_file(root.join("docs/building.md")).expect("removed");
        assert!(matches!(
            check(root, every()),
            Err(Error::File { doing: "reading", path, .. }) if path.ends_with("docs/building.md")
        ));
        workspace(root);
        std::fs::write(root.join("docs/cli/standard.md"), "# The standard\n").expect("written");
        assert!(matches!(
            check(root, every()),
            Err(Error::Unmarked("docs/cli/standard.md", _))
        ));
        std::fs::remove_file(root.join("docs/cli/standard.md")).expect("removed");
        assert!(matches!(
            check(root, every()),
            Err(Error::File { doing: "reading", path, .. }) if path.ends_with("docs/cli/standard.md")
        ));
        workspace(root);
        std::fs::remove_file(root.join("manual/terminology.yaml")).expect("removed");
        assert!(matches!(check(root, every()), Err(Error::Manual(_))));
        workspace(root);
        std::fs::remove_file(
            root.join(crate::wayland::CRATE)
                .join(atomos_wayland_scanner::pins::PINS),
        )
        .expect("removed");
        assert!(matches!(check(root, every()), Err(Error::Wayland(_))));
        let generated = generate(root, every());
        assert!(matches!(generated, Err(Error::Wayland(_))), "{generated:?}");
        workspace(root);
        let schema = root.join("crates/atomos-web-protocol/protocol.cddl");
        std::fs::write(&schema, "command = %\n").expect("written");
        let refused = check(root, every()).expect_err("refused");
        assert!(
            matches!(refused, Error::Protocol("web-protocol", _)),
            "{refused:?}"
        );
        assert_eq!(
            refused.to_string(),
            "web-protocol's code is not generated from its schema"
        );
        std::fs::remove_file(&schema).expect("removed");
        assert!(matches!(
            check(root, every()),
            Err(Error::File { doing: "reading", path, .. }) if path == schema
        ));
    }

    /// A file that cannot be written fails the command, saying which.
    #[test]
    fn a_file_that_cannot_be_written_is_said() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root);
        // A file where the vocabulary's directory goes: no directory is
        // made through it.
        std::fs::write(root.join("manual/styles"), "").expect("written");
        let refused = generate(root, every()).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!(
                "making the directory of {} failed",
                root.join("manual/styles/config/vocabularies/atomos/accept.txt")
                    .display()
            )
        );
        // A directory where the vocabulary goes: no file is written over
        // it.
        std::fs::remove_file(root.join("manual/styles")).expect("removed");
        std::fs::create_dir_all(root.join("manual/styles/config/vocabularies/atomos/accept.txt"))
            .expect("made");
        let refused = generate(root, every()).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!(
                "writing {} failed",
                root.join("manual/styles/config/vocabularies/atomos/accept.txt")
                    .display()
            )
        );
    }
}
