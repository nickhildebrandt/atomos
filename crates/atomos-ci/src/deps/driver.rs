// SPDX-License-Identifier: Apache-2.0

//! The C libraries the build program links (decision 0200, its dated
//! sentence of 2026-12-30): none but the ones README's first step installs.
//! A build from source begins on Debian 13 with Git, a C toolchain, rustup
//! and the packages that step's line names, and builds `cargo xtask` before
//! anything else is installed (README, "Build from source"): a C library
//! the build program links beyond that line stops the first step on a new
//! machine before `cargo xtask setup` can install anything -- found here at
//! the commit, not by the release's run of the README hours later.
//!
//! What is linked is read where it is said: in the build program's graph as
//! Cargo resolves it for that one package -- its normal and build
//! dependencies, the features its build turns on (`cargo tree`) -- a
//! package's `links` key, as its manifest says it (`cargo metadata`), a
//! build script that asks pkg-config, and a `#[link]` attribute in a
//! member's sources. What is allowed is no list of its own: a package the
//! README's line installs whose row of `ci/tools.tsv` names the file the
//! library is linked in (its `used by`), so that the line, the list and the
//! links are held to each other. A library of a crate of the registry is
//! never allowed: it is linked by a key or a build script, which the
//! build program does without.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_conformance::tools::Kind;

use crate::process::Program;
use crate::tools::Tool;

/// The build program: the package `cargo xtask` runs (`.cargo/config.toml`).
pub const DRIVER: &str = "atomos-xtask";

/// The mark of README's step that installs what a build from source needs
/// before `cargo xtask` is built, as the readme stage reads it.
pub const SOURCE: &str = "<!-- debian-13: source -->";

/// How a package of the build program's graph links a C library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum How {
    /// By its manifest's `links` key, named.
    Links(String),
    /// By a build script that asks pkg-config.
    PkgConfig,
    /// By a `#[link]` attribute naming the library, in the file, a path from
    /// the repository's root.
    Attribute {
        /// The file.
        file: String,
        /// The library.
        name: String,
    },
}

/// A package of the build program's graph that links a C library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Linking {
    /// The package.
    pub package: String,
    /// Its directory, a path from the repository's root, where it is a
    /// member of the workspace.
    pub directory: Option<String>,
    /// How it links.
    pub how: How,
}

/// A package of the build program's graph, as `cargo tree` says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// Its name.
    pub name: String,
    /// Its directory, where it is a member of the workspace: as Cargo says
    /// it, absolute.
    pub directory: Option<PathBuf>,
}

/// The packages of `cargo tree --prefix none --format '{p}'`, each once.
/// The tree's format has no field for a package's `links` key (`{l}` is
/// its licence): [`asked`] takes the keys from `cargo metadata`.
#[must_use]
pub fn read_tree(said: &str) -> Vec<Package> {
    let mut packages: Vec<Package> = Vec::new();
    for line in said.lines() {
        let Some(name) = line.split_whitespace().next() else {
            continue;
        };
        if packages.iter().any(|known| known.name == name) {
            continue;
        }
        let directory = line
            .split_once(" (")
            .and_then(|(_, rest)| rest.split_once(')'))
            .map(|(path, _)| path)
            .filter(|path| path.starts_with('/'))
            .map(PathBuf::from);
        packages.push(Package {
            name: name.to_owned(),
            directory,
        });
    }
    packages
}

/// The packages `cargo tree --invert pkg-config --depth 1 --prefix none
/// --format '{p}'` says depend on pkg-config, pkg-config itself not among
/// them.
#[must_use]
pub fn read_asking(said: &str) -> Vec<String> {
    said.lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| *name != "pkg-config")
        .map(str::to_owned)
        .collect()
}

/// The libraries `source` names in a `#[link(name = "...")]` attribute.
#[must_use]
pub fn attributes(source: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in source.lines() {
        let Some(after) = line.trim_start().strip_prefix("#[link(") else {
            continue;
        };
        let Some(after) = after.split("name").nth(1) else {
            continue;
        };
        if let Some(name) = after.split('"').nth(1) {
            names.push(name.to_owned());
        }
    }
    names
}

/// The packages the README's step marked [`SOURCE`] installs with apt, in
/// `readme`'s text.
#[must_use]
pub fn installed(readme: &str) -> Vec<String> {
    let Some((_, after)) = readme.split_once(SOURCE) else {
        return Vec::new();
    };
    let block = after
        .split_once("```sh")
        .and_then(|(_, rest)| rest.split_once("```"))
        .map_or("", |(block, _)| block);
    block
        .lines()
        .filter_map(|line| line.split_once("apt install"))
        .flat_map(|(_, words)| words.split_whitespace())
        .filter(|word| !word.starts_with('-'))
        .map(str::to_owned)
        .collect()
}

/// Every C library `linking` says the build program links that no package
/// `installed` installs by a row of `tools` naming where it is linked, each
/// said; a library of the registry is never one of them.
#[must_use]
pub fn findings(linking: &[Linking], installed: &[String], tools: &[Tool]) -> Vec<String> {
    let allowed: Vec<&str> = tools
        .iter()
        .filter(|tool| tool.kind == Kind::Package && installed.contains(&tool.name))
        .map(|tool| tool.used_by.split(" (").next().unwrap_or_default())
        .collect();
    let mut found = Vec::new();
    for one in linking {
        let held = match (&one.how, &one.directory) {
            (How::Attribute { file, .. }, _) => allowed.contains(&file.as_str()),
            (How::Links(_) | How::PkgConfig, Some(directory)) => allowed
                .iter()
                .any(|path| path.starts_with(&format!("{directory}/"))),
            (_, None) => false,
        };
        if held {
            continue;
        }
        let how = match &one.how {
            How::Links(name) => format!("its links key, {name}"),
            How::PkgConfig => "a build script that asks pkg-config".to_owned(),
            How::Attribute { file, name } => format!("#[link(name = {name:?})] in {file}"),
        };
        found.push(format!(
            "the build program ({DRIVER}) links a C library through {} by {how}: it links none but \
             the ones README's first step installs, each by a row of ci/tools.tsv naming the file \
             it is linked in (decision 0200) -- a new machine stops there before `cargo xtask \
             setup` can install anything",
            one.package
        ));
    }
    found
}

atomos_error::error! {
    /// Why what the build program links could not be judged.
    #[derive(Debug)]
    pub enum Error {
        /// Cargo could not be asked for the graph.
        #[error("cargo tree could not be asked for the build program's graph")]
        Asked(#[from] atomos_syscall_process::supervision::Error),
        /// Cargo was asked, and did not say the graph.
        #[error("cargo tree did not say the build program's graph: {why}")]
        Refused {
            /// What Cargo said.
            why: String,
        },
        /// A file the judgement reads could not be read.
        #[error("{} could not be read", path.display())]
        Unread {
            /// The file or the directory.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The list of the host's tools is out of its form.
        #[error(transparent)]
        Tools(#[from] atomos_conformance::tools::Malformed),
    }
}

/// What a judgement reads beside the build program's graph: the
/// repository's README and its list of the host's tools (ci/tools.tsv),
/// and the `links` key of every package of the workspace's graph that has
/// one, by its name, as `cargo metadata` says it.
#[derive(Debug, Clone, Copy)]
pub struct Read<'a> {
    /// The README's text.
    pub readme: &'a str,
    /// ci/tools.tsv's text.
    pub tools: &'a str,
    /// The `links` keys, by package.
    pub keys: &'a BTreeMap<String, String>,
}

/// What [`findings`] says of the repository written out at `root`, `cargo`
/// asked for its graph, against what is `read` beside it: each C library
/// linked that README's first step does not install, and how many it
/// links in all.
///
/// # Errors
///
/// [`Error`]: what Cargo, the list or a member's sources could not answer.
pub fn judged(root: &Path, cargo: &Program, read: Read<'_>) -> Result<(Vec<String>, usize), Error> {
    let Read {
        readme,
        tools,
        keys,
    } = read;
    let tools = crate::tools::read(tools)?;
    let linking = asked(root, cargo, keys)?;
    Ok((
        findings(&linking, &installed(readme), &tools),
        linking.len(),
    ))
}

/// What the build program's graph links, asked of `cargo` in the
/// repository written out at `root`: its packages by `cargo tree`, the
/// `links` key of each that `keys` names, and the sources of its members
/// read there.
///
/// # Errors
///
/// [`Error`]: what Cargo or a member's sources could not answer.
pub fn asked(
    root: &Path,
    cargo: &Program,
    keys: &BTreeMap<String, String>,
) -> Result<Vec<Linking>, Error> {
    let tree = |more: &[&str]| -> Result<String, Error> {
        let said = cargo
            .clone()
            .args(["tree", "--locked", "--offline", "--package", DRIVER])
            .args(["--edges", "normal,build", "--prefix", "none"])
            .args(more)
            .current_dir(root)
            .output(crate::deps::metadata::WITHIN)?;
        let errors = String::from_utf8_lossy(&said.errors);
        if said.exit.success() {
            Ok(String::from_utf8_lossy(&said.output).into_owned())
        } else if errors.contains("did not match any packages") {
            // Nothing of the graph asks pkg-config.
            Ok(String::new())
        } else {
            Err(Error::Refused {
                why: errors.trim().to_owned(),
            })
        }
    };
    let packages = read_tree(&tree(&["--format", "{p}"])?);
    let asking = read_asking(&tree(&[
        "--invert",
        "pkg-config",
        "--depth",
        "1",
        "--format",
        "{p}",
    ])?);
    let relative = |directory: &Path| {
        directory
            .strip_prefix(root)
            .ok()
            .map(|path| path.to_string_lossy().into_owned())
    };
    let mut linking = Vec::new();
    for package in &packages {
        let directory = package.directory.as_deref().and_then(relative);
        if let Some(name) = keys.get(&package.name) {
            linking.push(Linking {
                package: package.name.clone(),
                directory: directory.clone(),
                how: How::Links(name.clone()),
            });
        }
        if asking.contains(&package.name) {
            linking.push(Linking {
                package: package.name.clone(),
                directory: directory.clone(),
                how: How::PkgConfig,
            });
        }
        let Some(directory) = directory else {
            continue;
        };
        for file in sources(&root.join(&directory).join("src"))? {
            let text = std::fs::read_to_string(&file).map_err(|source| Error::Unread {
                path: file.clone(),
                source,
            })?;
            for name in attributes(&text) {
                linking.push(Linking {
                    package: package.name.clone(),
                    directory: Some(directory.clone()),
                    how: How::Attribute {
                        file: relative(&file).unwrap_or_default(),
                        name,
                    },
                });
            }
        }
    }
    Ok(linking)
}

/// Every Rust file under `directory`, in the order of their paths.
fn sources(directory: &Path) -> Result<Vec<PathBuf>, Error> {
    let unread = |path: &Path| {
        let path = path.to_owned();
        move |source| Error::Unread { path, source }
    };
    let mut found = Vec::new();
    let mut left = vec![directory.to_owned()];
    while let Some(here) = left.pop() {
        for entry in std::fs::read_dir(&here).map_err(unread(&here))? {
            let path = entry.map_err(unread(&here))?.path();
            if path.is_dir() {
                left.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                found.push(path);
            }
        }
    }
    found.sort();
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::{How, Linking, attributes, findings, installed, read_asking, read_tree};
    use crate::tools::read;

    /// The README's step as it stands: OpenSSL's development files beside
    /// Git, the C toolchain and rustup.
    const README: &str = "# A\n\n<!-- debian-13: source -->\n```sh\nsudo apt update\nsudo apt \
                          install git build-essential rustup libssl-dev\ngit clone x\n```\n\n\
                          <!-- debian-13: host -->\n```sh\nsudo apt install other\n```\n";

    /// The rows of ci/tools.tsv the judgement reads, in its form.
    fn tools() -> Vec<crate::tools::Tool> {
        read(
            "# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\twhy\n\
             package\tgit\t-\tall\tcrates/atomos-ci/src/affected.rs\tthe tree\n\
             package\tlibssl-dev\t-\tall\tcrates/atomos-openssl/src/raw/ffi.rs (ssl)\tOpenSSL\n\
             package\tlibzstd-dev\t-\tcompile\tcrates/atomos-archive-decoder/Cargo.toml (zstd)\t\
             libzstd\n",
        )
        .expect("the rows")
    }

    /// OpenSSL as the build program links it: two attributes in its binding.
    fn openssl() -> Vec<Linking> {
        ["ssl", "crypto"]
            .into_iter()
            .map(|name| Linking {
                package: "atomos-openssl".to_owned(),
                directory: Some("crates/atomos-openssl".to_owned()),
                how: How::Attribute {
                    file: "crates/atomos-openssl/src/raw/ffi.rs".to_owned(),
                    name: name.to_owned(),
                },
            })
            .collect()
    }

    #[test]
    fn cargo_s_tree_is_read_into_its_packages_each_once() {
        // Partition: a member with its path, a package of the registry, the
        // same said again, and a line of no package.
        let said = "atomos-xtask v0.1.0 (/w/crates/atomos-xtask)\n\
                    zstd-sys v2.2.0+zstd.1.6.0\n\
                    zstd-sys v2.2.0+zstd.1.6.0 (*)\n\
                    \n";
        let packages = read_tree(said);
        assert_eq!(packages.len(), 2, "{packages:?}");
        assert_eq!(
            packages[0].directory.as_deref(),
            Some(std::path::Path::new("/w/crates/atomos-xtask"))
        );
        assert_eq!(packages[1].name, "zstd-sys");
        assert_eq!(packages[1].directory, None);
        assert_eq!(
            read_asking("pkg-config v0.3.32\nzstd-sys v2.2.0\n"),
            ["zstd-sys"]
        );
    }

    #[test]
    fn a_link_attribute_and_the_readme_s_packages_are_read_where_they_stand() {
        assert_eq!(
            attributes(
                "#[link(name = \"ssl\")]\n    #[link(name=\"crypto\", kind = \"dylib\")]\n// #[link(name = \"no\")]\n"
            ),
            ["ssl", "crypto"]
        );
        assert_eq!(
            installed(README),
            ["git", "build-essential", "rustup", "libssl-dev"],
            "the step marked source alone, its apt line's packages"
        );
        assert_eq!(installed("no mark"), Vec::<String>::new());
    }

    /// Requirement: the build program links no C library but the ones
    /// README's first step installs (decision 0200). Technique: the
    /// breaker -- the graph of 2026-12-29, the decoder's libraries through
    /// atomos-ci -- beside the graph as it stands. Oracle: the decision --
    /// OpenSSL, which the line installs by the row naming its binding, held;
    /// each other library said, and OpenSSL too once the line drops it.
    #[test]
    fn a_c_library_the_readme_s_first_step_does_not_install_is_found() {
        let line = installed(README);
        assert_eq!(findings(&openssl(), &line, &tools()), Vec::<String>::new());
        let mut broken = openssl();
        broken.push(Linking {
            package: "zstd-sys".to_owned(),
            directory: None,
            how: How::Links("zstd".to_owned()),
        });
        broken.push(Linking {
            package: "zstd-sys".to_owned(),
            directory: None,
            how: How::PkgConfig,
        });
        let found = findings(&broken, &line, &tools());
        assert_eq!(found.len(), 2, "{found:#?}");
        assert!(
            found[0].contains("through zstd-sys by its links key, zstd"),
            "{found:#?}"
        );
        assert!(
            found[1].contains("a build script that asks pkg-config"),
            "{found:#?}"
        );
        // A row of the list alone allows nothing: the line installs it.
        let without = installed(&README.replace(" libssl-dev", ""));
        let found = findings(&openssl(), &without, &tools());
        assert_eq!(found.len(), 2, "{found:#?}");
        assert!(
            found[0].contains("#[link(name = \"ssl\")] in crates/atomos-openssl/src/raw/ffi.rs")
        );
        // Nor does the line without the row naming the file: a library
        // linked elsewhere is no package's of the line.
        let elsewhere: Vec<Linking> = openssl()
            .into_iter()
            .map(|mut one| {
                one.how = How::Attribute {
                    file: "crates/atomos-other/src/lib.rs".to_owned(),
                    name: "ssl".to_owned(),
                };
                one
            })
            .collect();
        assert_eq!(findings(&elsewhere, &line, &tools()).len(), 2);
    }
}
