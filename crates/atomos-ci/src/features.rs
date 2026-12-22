// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask features regenerate` and `check`: what cargo resolves --
//! the features each build root turns on in each crate it builds --
//! written down where `atomos-epoch` reads it (decision 0159's amendment of
//! 2026-12-22, CONTRIBUTING.md §13).
//!
//! Cargo unifies a crate's features across what one build links, so a
//! member's manifest can change the code of a crate an epoch takes in
//! without a file beneath that epoch changing. A build script may run no
//! program to ask cargo (§3); the driver runs cargo already, so the
//! resolution is read here and checked in, and the build scripts read the
//! file. The build roots: the workspace, the workspace with its tests'
//! dependencies, and each program whose build works out a cache epoch --
//! whose tree holds `atomos-epoch` -- each as `cargo tree` resolves it.
//! Beside them, the hash of what cargo resolves from: the workspace's
//! manifest, the lock and every member's manifest, hashed as
//! `atomos_epoch::resolved::inputs` hashes them, so that a build script
//! knows a file written from other manifests.
//!
//! `regenerate` writes the file; `check` writes nothing and fails where the
//! file differs, byte for byte: the `deps` stage's check.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_output::Output;

use crate::process::{self, Program};

/// The file, from the workspace's directory.
pub const FILE: &str = "crates/atomos-epoch/data/resolved-features.tsv";

/// The crate a program's tree holds when its build works out a cache
/// epoch: the build scripts' build-dependency crate (§5d rule 8).
pub const EPOCH: &str = "atomos-epoch";

/// What a crate's row says when the root turns none of its features on.
pub const NONE: &str = "-";

/// How long one question to cargo may take: `cargo tree` of the whole
/// workspace answers in well under a second.
const WITHIN: Duration = Duration::from_secs(120);

/// The file's head: what it is and who writes it.
const HEAD: &str = "\
# What cargo resolves: the features each build root turns on in each crate
# it builds, which cargo unifies across the root (decision 0159,
# CONTRIBUTING.md section 13). Written by `cargo xtask features regenerate`
# from the workspace's manifest, Cargo.lock and every member's manifest,
# whose hash is the inputs line; never by hand. The deps stage writes it
# again and fails a commit where it differs. The roots: the workspace, the
# workspace with its tests' dependencies, and each program whose build
# works out a cache epoch.
";

/// Why the resolution could not be read or written down.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Cargo could not be run.
    #[error("cargo could not be asked")]
    Asked(#[from] process::Error),
    /// Cargo refused.
    #[error("{asked} failed: {said}")]
    Refused {
        /// What was asked.
        asked: String,
        /// What cargo said.
        said: String,
    },
    /// `cargo metadata`'s answer is not in its form.
    #[error("cargo metadata's answer is not in its form")]
    Metadata(#[source] crate::json::Unparsed),
    /// A line of `cargo tree`'s answer that is no package and its features.
    #[error("line {line} of {asked}'s answer, {text:?}, is no package and its features")]
    Tree {
        /// What was asked.
        asked: String,
        /// Which line, counting from one.
        line: usize,
        /// What it says.
        text: String,
    },
    /// A member's manifest outside the workspace's directory.
    #[error("{} is no file of the workspace at {}", manifest.display(), root.display())]
    Outside {
        /// The manifest.
        manifest: PathBuf,
        /// The workspace's directory.
        root: PathBuf,
    },
    /// The file is not there, where a check looks for it.
    #[error("{FILE} is not there; `cargo xtask features regenerate` writes it")]
    Absent,
    /// The file is not what cargo resolves.
    #[error(
        "{FILE} is not what cargo resolves from this workspace's lock and manifests, byte for \
         byte; `cargo xtask features regenerate` writes it anew (decision 0159){lines}"
    )]
    Differs {
        /// The first lines only the file holds, each after `- `, then those
        /// only cargo's resolution does, each after `+ `, a line each.
        lines: String,
    },
    /// A file that could not be read or written.
    #[error("{} could not be {done}", path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// `read` or `written`.
        done: &'static str,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

/// What `cargo metadata --no-deps` says of the workspace that is read here.
#[derive(Debug, serde::Deserialize)]
struct Metadata {
    /// The workspace's members.
    packages: Vec<Package>,
    /// The workspace's directory.
    workspace_root: PathBuf,
}

/// A member, as `cargo metadata` says it.
#[derive(Debug, serde::Deserialize)]
struct Package {
    /// Its name.
    name: String,
    /// Its manifest's path.
    manifest_path: PathBuf,
    /// Its targets.
    targets: Vec<Target>,
}

/// A target of a member.
#[derive(Debug, serde::Deserialize)]
struct Target {
    /// Its kinds: `lib`, `bin`, `test` and the like.
    kind: Vec<String>,
}

/// FNV-1a over some bytes, continuing from `carried`: the published
/// function, as `atomos_epoch::hash` computes it -- that crate is a build
/// dependency alone (§5d rule 8), so the driver writes its ten lines
/// again, and `atomos-epoch`'s test of the checked-in file holds the two
/// to one answer.
fn hash(bytes: &[u8], mut carried: u64) -> u64 {
    for byte in bytes {
        carried ^= u64::from(*byte);
        carried = carried.wrapping_mul(0x0000_0100_0000_01b3);
    }
    carried
}

/// [`hash`] of one field: its length as eight bytes, then its bytes, as
/// `atomos_epoch::field`.
fn field(bytes: &[u8], carried: u64) -> u64 {
    hash(bytes, hash(&(bytes.len() as u64).to_le_bytes(), carried))
}

/// The hash of what cargo resolves from, as `atomos_epoch::resolved::inputs`
/// computes it: the workspace's manifest, the lock and each member's
/// manifest, by their paths from `root` in their bytes' order, each path
/// and its bytes a field, from FNV-1a's offset basis.
///
/// # Errors
///
/// [`Error::File`] for a file that cannot be read.
pub fn inputs(root: &Path, manifests: &[PathBuf]) -> Result<u64, Error> {
    let mut named: Vec<PathBuf> = vec!["Cargo.toml".into(), "Cargo.lock".into()];
    named.extend(manifests.iter().cloned());
    named.sort_by(|one, other| {
        one.as_os_str()
            .as_encoded_bytes()
            .cmp(other.as_os_str().as_encoded_bytes())
    });
    named.dedup();
    let mut carried = 0xcbf2_9ce4_8422_2325;
    for name in named {
        let path = root.join(&name);
        let bytes = std::fs::read(&path).map_err(|source| Error::File {
            path,
            done: "read",
            source,
        })?;
        carried = field(&bytes, field(name.as_os_str().as_encoded_bytes(), carried));
    }
    Ok(carried)
}

/// `cargo tree --prefix none --format '{p}\t{f}'`'s answer, read: each
/// crate it builds as `name version`, with the features the root turns on
/// in it, comma-separated, or [`NONE`] -- each pair once. A crate built
/// two ways in one root, for the target and for a build script, has a row
/// each way.
///
/// # Errors
///
/// [`Error::Tree`] for a line that is neither empty nor a package and its
/// features.
pub fn rows(asked: &str, answer: &str) -> Result<BTreeSet<(String, String)>, Error> {
    let mut rows = BTreeSet::new();
    for (at, line) in answer.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let refused = || Error::Tree {
            asked: asked.to_owned(),
            line: at + 1,
            text: line.to_owned(),
        };
        // ` (*)`: a crate said again, its dependencies already said.
        let (package, features) = line
            .strip_suffix(" (*)")
            .unwrap_or(line)
            .split_once('\t')
            .ok_or_else(refused)?;
        let mut words = package.split(' ');
        let (Some(name), Some(version)) = (
            words.next().filter(|name| !name.is_empty()),
            words
                .next()
                .and_then(|version| version.strip_prefix('v'))
                .filter(|version| !version.is_empty()),
        ) else {
            return Err(refused());
        };
        let features = if features.is_empty() {
            NONE
        } else if features.contains([' ', '\t']) {
            return Err(refused());
        } else {
            features
        };
        rows.insert((format!("{name} {version}"), features.to_owned()));
    }
    Ok(rows)
}

/// The file's text: its head, the inputs, then each root's rows.
#[must_use]
pub fn written(inputs: u64, roots: &[(String, BTreeSet<(String, String)>)]) -> String {
    let mut text = format!("{HEAD}inputs\t{inputs:016x}\n");
    for (root, rows) in roots {
        for (package, features) in rows {
            let _ = writeln!(text, "{root}\t{package}\t{features}");
        }
    }
    text
}

/// What cargo resolves in the workspace at `root`, as the file says it.
///
/// # Errors
///
/// [`Error`], where cargo cannot be asked or its answer read.
pub fn generated(root: &Path) -> Result<String, Error> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"));
    let ask = |arguments: &[&str]| -> Result<String, Error> {
        let program = Program::new(&cargo)
            .args(arguments)
            .args(["--frozen", "--offline"])
            .current_dir(root);
        let said = program.output(WITHIN)?;
        if !said.exit.success() {
            return Err(Error::Refused {
                asked: program.said(),
                said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
            });
        }
        Ok(String::from_utf8_lossy(&said.output).into_owned())
    };
    let metadata: Metadata =
        serde_json::from_str(&ask(&["metadata", "--format-version", "1", "--no-deps"])?)
            .map_err(|source| Error::Metadata(crate::json::Unparsed::of(&source)))?;
    let mut manifests = Vec::new();
    for package in &metadata.packages {
        let manifest = package
            .manifest_path
            .strip_prefix(&metadata.workspace_root)
            .map_err(|_| Error::Outside {
                manifest: package.manifest_path.clone(),
                root: metadata.workspace_root.clone(),
            })?;
        manifests.push(manifest.to_path_buf());
    }

    let tree = |arguments: &[&str]| -> Result<BTreeSet<(String, String)>, Error> {
        let mut asked = vec!["tree", "--prefix", "none", "--format", "{p}\t{f}"];
        asked.extend_from_slice(arguments);
        rows(&asked.join(" "), &ask(&asked)?)
    };
    let mut roots = vec![
        (
            "workspace".to_owned(),
            tree(&["--workspace", "--edges", "normal,build"])?,
        ),
        (
            "workspace-tests".to_owned(),
            tree(&["--workspace", "--edges", "normal,build,dev"])?,
        ),
    ];
    // The programs whose build can hold the epochs' crate: those the
    // workspace's tree, inverted at it, names -- the whole workspace turns
    // on every feature one program's build does, so none is missed -- and
    // of them, those whose own tree holds it.
    let linking: BTreeSet<String> =
        tree(&["--workspace", "--edges", "normal,build", "--invert", EPOCH])?
            .into_iter()
            .filter_map(|(package, _)| package.split(' ').next().map(str::to_owned))
            .collect();
    let mut programs: Vec<&str> = metadata
        .packages
        .iter()
        .filter(|package| {
            linking.contains(&package.name)
                && package
                    .targets
                    .iter()
                    .any(|target| target.kind.iter().any(|kind| kind == "bin"))
        })
        .map(|package| package.name.as_str())
        .collect();
    programs.sort_unstable();
    for program in programs {
        let rows = tree(&["--package", program, "--edges", "normal,build"])?;
        if rows
            .iter()
            .any(|(package, _)| package.split(' ').next() == Some(EPOCH))
        {
            roots.push((program.to_owned(), rows));
        }
    }
    Ok(written(
        inputs(&metadata.workspace_root, &manifests)?,
        &roots,
    ))
}

/// The lines of `one` that `other` does not hold, the first few: what a
/// check says of a file that differs.
fn apart(one: &str, other: &str, most: usize) -> Vec<String> {
    let held: BTreeSet<&str> = other.lines().collect();
    one.lines()
        .filter(|line| !held.contains(line))
        .take(most)
        .map(str::to_owned)
        .collect()
}

/// `cargo xtask features regenerate|check [--workspace <directory>]`, run:
/// 0 written or as cargo resolves, 1 a file that differs or cargo that
/// cannot be asked, 3 a usage error. The workspace is the repository's the
/// driver was started in where none is named.
pub fn main(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    let (write, rest) = match arguments.split_first() {
        Some((command, rest)) if command == "regenerate" => (true, rest),
        Some((command, rest)) if command == "check" => (false, rest),
        _ => {
            output.error(
                "features takes regenerate or check: features regenerate|check \
                 [--workspace <directory>]",
            );
            return ExitCode::from(crate::task::USAGE);
        }
    };
    let root = match rest {
        [] => {
            let here = std::env::current_dir().unwrap_or_default();
            match crate::repository::root(&here) {
                Ok(root) => root,
                Err(error) => {
                    output.error(&atomos_error::said(&error));
                    return ExitCode::FAILURE;
                }
            }
        }
        [flag, directory] if flag == "--workspace" => PathBuf::from(directory),
        _ => {
            output.error("features takes one option: --workspace <directory>");
            return ExitCode::from(crate::task::USAGE);
        }
    };
    match run(&root, write) {
        Ok(said) => {
            output.note(&said);
            ExitCode::SUCCESS
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// The file of the workspace at `root` held to what cargo resolves, byte
/// for byte, as the deps stage holds it ([`crate::deps::features`]): what
/// is said of it.
///
/// # Errors
///
/// [`Error`], [`Error::Absent`] and [`Error::Differs`] among it.
pub fn check(root: &Path) -> Result<String, Error> {
    run(root, false)
}

/// The file of the workspace at `root` written, or held to what cargo
/// resolves: what is said of it.
///
/// # Errors
///
/// [`Error`], [`Error::Absent`] and [`Error::Differs`] among it for a file
/// a check finds missing or other than cargo resolves.
fn run(root: &Path, write: bool) -> Result<String, Error> {
    let fresh = generated(root)?;
    let path = root.join(FILE);
    let held = match std::fs::read_to_string(&path) {
        Ok(held) => Some(held),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(source) => {
            return Err(Error::File {
                path,
                done: "read",
                source,
            });
        }
    };
    if held.as_deref() == Some(fresh.as_str()) {
        return Ok(format!("{FILE} is what cargo resolves, byte for byte"));
    }
    if write {
        std::fs::write(&path, &fresh).map_err(|source| Error::File {
            path: path.clone(),
            done: "written",
            source,
        })?;
        return Ok(format!("{FILE} written anew"));
    }
    let Some(held) = held else {
        return Err(Error::Absent);
    };
    let mut lines = String::new();
    for (sign, apart) in [
        ('-', apart(&held, &fresh, 5)),
        ('+', apart(&fresh, &held, 5)),
    ] {
        for line in apart {
            let _ = write!(lines, "\n{sign} {line}");
        }
    }
    Err(Error::Differs { lines })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::{prop, prop_assert_eq, proptest};

    use super::{Error, NONE, apart, field, hash, rows, written};

    #[test]
    fn the_hash_is_fnv_1a_framed_as_the_epochs_frame_it() {
        // Technique: known answer; oracle: FNV-1a's published values for ""
        // and "a", and atomos-epoch's framing -- eight bytes of length,
        // least significant first, then the bytes.
        assert_eq!(hash(b"", 0xcbf2_9ce4_8422_2325), 0xcbf2_9ce4_8422_2325);
        assert_eq!(hash(b"a", 0xcbf2_9ce4_8422_2325), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(
            field(b"ab", 0xcbf2_9ce4_8422_2325),
            hash(
                b"ab",
                hash(&[2, 0, 0, 0, 0, 0, 0, 0], 0xcbf2_9ce4_8422_2325)
            )
        );
    }

    #[test]
    fn a_tree_is_read_as_each_crate_and_its_features_once() {
        // Technique: example-based; oracle: cargo tree's `{p}` -- name,
        // `v` and version, then a path or `(proc-macro)` -- and `{f}`,
        // features comma-separated, ` (*)` after a crate said again.
        let read = rows(
            "tree",
            "a v0.1.0 (/w/crates/a)\t\n\
             serde_json v1.0.140\tdefault,std\n\
             serde_json v1.0.140\tdefault,std (*)\n\n\
             indoc v2.0.7 (proc-macro)\t\n\
             serde_json v1.0.140\tstd\n",
        )
        .expect("read");
        let expected: BTreeSet<(String, String)> = [
            ("a 0.1.0", NONE),
            ("indoc 2.0.7", NONE),
            ("serde_json 1.0.140", "default,std"),
            ("serde_json 1.0.140", "std"),
        ]
        .into_iter()
        .map(|(package, features)| (package.to_owned(), features.to_owned()))
        .collect();
        assert_eq!(read, expected);
    }

    #[test]
    fn a_line_that_is_no_crate_and_its_features_is_refused_by_its_place() {
        // Technique: error guessing, one form a case; oracle: the line said.
        for (answer, line) in [
            ("a v1.0.0\t\nno tab here\n", 2),
            ("\tstd\n", 1),
            ("a 1.0.0\tstd\n", 1),
            ("a v\tstd\n", 1),
            ("a v1.0.0\tstd extra\n", 1),
        ] {
            let refused = rows("tree -p x", answer).expect_err("refused");
            assert!(
                matches!(&refused, Error::Tree { line: at, .. } if *at == line),
                "{answer:?}: {refused:?}"
            );
            assert!(
                atomos_error::said(&refused)
                    .starts_with(&format!("line {line} of tree -p x's answer, ")),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    #[test]
    fn the_file_is_its_head_its_inputs_and_each_root_s_rows() {
        // Technique: known answer; oracle: the format atomos-epoch's reader
        // takes -- `inputs`, sixteen lowercase digits, three fields a row.
        let roots = vec![
            (
                "workspace".to_owned(),
                BTreeSet::from([("a 0.1.0".to_owned(), NONE.to_owned())]),
            ),
            (
                "atomos-cli".to_owned(),
                BTreeSet::from([("b 1.0.0".to_owned(), "std".to_owned())]),
            ),
        ];
        let text = written(0xff, &roots);
        assert!(text.starts_with("# What cargo resolves"), "{text}");
        assert!(
            text.ends_with(
                "\ninputs\t00000000000000ff\nworkspace\ta 0.1.0\t-\natomos-cli\tb 1.0.0\tstd\n"
            ),
            "{text}"
        );
        assert_eq!(apart("a\nb\nc\n", "b\n", 1), ["a"]);
    }

    proptest! {
        #[test]
        fn any_answer_is_read_or_refused_and_a_row_read_is_a_row_written(
            answer in ".{0,200}",
            name in "[a-z_-]{1,10}",
            version in "[0-9]\\.[0-9]{1,2}\\.[0-9]",
            features in prop::collection::btree_set("[a-z_]{1,8}", 0..4),
        ) {
            // Technique: property; oracle: no panic on any text, and the
            // row cargo writes for a crate read back as that crate.
            let _ = rows("tree", &answer);
            let joined = features.iter().cloned().collect::<Vec<_>>().join(",");
            let line = format!("{name} v{version}\t{joined}\n");
            let expected = if joined.is_empty() { NONE.to_owned() } else { joined };
            prop_assert_eq!(
                rows("tree", &line).expect("read"),
                BTreeSet::from([(format!("{name} {version}"), expected)])
            );
        }
    }
}
