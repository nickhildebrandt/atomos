// SPDX-License-Identifier: Apache-2.0

//! What cargo resolves: the features each build root turns on in each crate
//! it builds, as the file `cargo xtask features regenerate` writes it and
//! `atomos-epoch` reads it (decision 0159's amendment of 2026-12-22, §13):
//! the one writer and the one reader of its form, and the hash of what it
//! was read from.
//!
//! Cargo unifies a crate's features across what one build links: a member
//! that turns on `serde_json`'s `preserve_order` changes the `serde_json`
//! every other crate of that build compiles, though no file beneath them
//! changed. Which features a crate gets is cargo's resolution, per build
//! root and not monotone in the roots, and a build script may run no
//! program to ask it (§3). So the resolution is read where running cargo is
//! the job -- the CI's driver, `cargo xtask features` -- and checked in,
//! here: one row a crate and feature set per build root, and the hash of
//! the lock and of every member's manifest it was read from. The `deps`
//! stage reads it again and fails a commit whose file differs, byte for
//! byte.
//!
//! A file written from another lock or another member's manifest -- an
//! edit not yet regenerated -- is stale: an epoch then takes the hash of
//! the lock and the manifests themselves, which any edit of them moves
//! (`atomos_epoch::Epochs::instructions` says so as a warning). Sound
//! always, exact on every commit the gate admits.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_crc::fnv::{START, field};
use atomos_tsv::Misfit;

use crate::Error as Refused;
use crate::Unread;

/// The file, from the workspace's directory.
pub const PATH: &str = "crates/atomos-epoch/data/resolved-features.tsv";

/// The command that writes it.
pub const REGENERATE: &str = "cargo xtask features regenerate";

/// What a crate's row says when the build turns none of its features on.
pub const NONE: &str = "-";

/// The build root of the workspace with its tests' dependencies: the one
/// root that builds what a dev-dependency turns on.
pub const WITH_TESTS: &str = "workspace-tests";

/// The file's head: what it is and who writes it.
pub const HEAD: &str = "\
# What cargo resolves: the features each build root turns on in each crate
# it builds, which cargo unifies across the root (decision 0159,
# CONTRIBUTING.md section 13). Written by `cargo xtask features regenerate`
# from the workspace's manifest, Cargo.lock and every member's manifest,
# whose hash is the inputs line; never by hand. The deps stage writes it
# again and fails a commit where it differs. The roots: the workspace, the
# workspace with its tests' dependencies, the release -- every program of
# release-set.tsv beside this file, built in one cargo invocation -- and
# each program whose build works out a cache epoch.
";

/// The file, read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Resolved {
    /// The hash of the lock and of every member's manifest it was read
    /// from ([`inputs`]).
    pub inputs: u64,
    /// Each build root by its name, in the file's order, with its rows: a
    /// crate, as `name version`, and the features the root turns on in it,
    /// comma-separated, or [`NONE`]. A crate built twice in one root -- for
    /// the target and for a build script -- has a row each way it is built.
    pub roots: Vec<(String, Vec<(String, String)>)>,
}

/// The file's inputs line: the word `inputs` and the hash of what it was
/// read from ([`inputs`]).
const INPUTS: atomos_tsv::Form<2> = atomos_tsv::Form::new(["inputs", "hash"]);

/// A root's row: the build root, a crate it builds, as `name version`, and
/// the features the root turns on in it.
const FEATURES: atomos_tsv::Form<3> = atomos_tsv::Form::new(["root", "crate", "features"]);

impl Resolved {
    /// The file's text: its [`HEAD`], the inputs as sixteen lowercase
    /// hexadecimal digits, then each root's rows, three fields a row.
    ///
    /// # Errors
    ///
    /// [`atomos_tsv::Unwritable`]: a field empty, or holding a tab or a
    /// line's end, which no row can hold.
    pub fn written(&self) -> Result<String, atomos_tsv::Unwritable> {
        let mut text = format!(
            "{HEAD}{}\n",
            INPUTS.write(["inputs", &format!("{:016x}", self.inputs)])?
        );
        for (root, rows) in &self.roots {
            for (package, features) in rows {
                let _ = writeln!(text, "{}", FEATURES.write([root, package, features])?);
            }
        }
        Ok(text)
    }
}

/// The file's text read.
///
/// # Errors
///
/// [`crate::Error`] for a line of neither form, an inputs line that is no
/// sixteen hexadecimal digits, a second one or none, an empty field or one
/// with a control character, and a root whose rows are not all together.
pub fn read(text: &str) -> Result<Resolved, Refused> {
    let mut resolved = Resolved::default();
    let mut inputs = None;
    for (at, line) in text.lines().enumerate() {
        let refused = |form| Refused::Line {
            line: at + 1,
            text: line.to_owned(),
            form,
        };
        if line.starts_with('#') {
            continue;
        }
        if let Ok(["inputs", hexadecimal]) = INPUTS.row(line) {
            if inputs.is_some() {
                return Err(refused("a second inputs line"));
            }
            let digits = hexadecimal.len() == 16
                && hexadecimal
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
            let Some(number) = digits
                .then(|| u64::from_str_radix(hexadecimal, 16).ok())
                .flatten()
            else {
                return Err(refused(
                    "an inputs line that is no sixteen lowercase hexadecimal digits",
                ));
            };
            inputs = Some(number);
            continue;
        }
        let [root, package, features] = match FEATURES.row(line) {
            Ok(values) => values,
            // A blank line has no field at all: it is no row.
            Err(Misfit::Empty(_)) if !line.trim().is_empty() => {
                return Err(refused("a row with an empty field"));
            }
            Err(Misfit::CarriageReturn(_)) => {
                return Err(refused("a row with a control character"));
            }
            Err(_) => {
                return Err(refused(
                    "a line that is neither the inputs nor a root's row of three fields",
                ));
            }
        };
        if [root, package, features]
            .iter()
            .any(|field| field.contains(char::is_control))
        {
            return Err(refused("a row with a control character"));
        }
        let row = (package.to_owned(), features.to_owned());
        let known = resolved.roots.iter().position(|(known, _)| known == root);
        match known {
            Some(at) if at + 1 == resolved.roots.len() => resolved.roots[at].1.push(row),
            Some(_) => return Err(refused("a root whose rows are not all together")),
            None => resolved.roots.push((root.to_owned(), vec![row])),
        }
    }
    let Some(inputs) = inputs else {
        return Err(Refused::Line {
            line: text.lines().count() + 1,
            text: String::new(),
            form: "a file without its inputs line",
        });
    };
    resolved.inputs = inputs;
    Ok(resolved)
}

/// The hash of what cargo resolves from, in the workspace at `root` whose
/// members are `members`: the workspace's manifest, the lock and each
/// member's manifest, by their paths from `root` in their bytes' order,
/// each path and its bytes a [`field`], from [`START`]: what the driver's
/// generator records, from cargo's list of the members, and a build script
/// compares, from the workspace's manifest.
///
/// # Errors
///
/// [`Unread`].
pub fn inputs(root: &Path, members: &[PathBuf]) -> Result<u64, Unread> {
    let mut named: Vec<PathBuf> = vec!["Cargo.toml".into(), "Cargo.lock".into()];
    named.extend(members.iter().map(|member| member.join("Cargo.toml")));
    named.sort_by(|one, other| {
        one.as_os_str()
            .as_encoded_bytes()
            .cmp(other.as_os_str().as_encoded_bytes())
    });
    named.dedup();
    let mut carried = START;
    for name in named {
        carried = field(name.as_os_str().as_encoded_bytes(), carried);
        let path = root.join(&name);
        let bytes = std::fs::read(&path).map_err(|source| Unread { path, source })?;
        carried = field(&bytes, carried);
    }
    Ok(carried)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::path::PathBuf;

    use atomos_crc::fnv::{START, field};
    use atomos_tsv::Unwritable;
    use proptest::prelude::{prop, prop_assert_eq, proptest};

    use super::{HEAD, Resolved, inputs, read};
    use crate::Error as Refused;

    #[test]
    fn a_file_is_its_inputs_and_each_root_s_rows_in_order() {
        // Technique: example-based; oracle: the format the driver's
        // generator writes -- comments, one inputs line, three fields a row.
        let read = read(
            "# what cargo resolves\ninputs\t00000000000000ff\n\
             workspace\tserde_json 1.0.140\tdefault,std\n\
             workspace\titoa 1.0.15\t-\n\
             atomos-cli\tserde_json 1.0.140\tstd\n",
        )
        .expect("read");
        assert_eq!(
            read,
            Resolved {
                inputs: 0xff,
                roots: vec![
                    (
                        "workspace".to_owned(),
                        vec![
                            ("serde_json 1.0.140".to_owned(), "default,std".to_owned()),
                            ("itoa 1.0.15".to_owned(), "-".to_owned()),
                        ]
                    ),
                    (
                        "atomos-cli".to_owned(),
                        vec![("serde_json 1.0.140".to_owned(), "std".to_owned())]
                    ),
                ],
            }
        );
    }

    #[test]
    fn the_file_is_written_as_its_head_its_inputs_and_each_root_s_rows() {
        // Technique: known answer; oracle: the form the reader takes --
        // `inputs`, sixteen lowercase digits, three fields a row -- after
        // the head, every line of which is a comment.
        let resolved = Resolved {
            inputs: 0xff,
            roots: vec![
                (
                    "workspace".to_owned(),
                    vec![("a 0.1.0".to_owned(), "-".to_owned())],
                ),
                (
                    "atomos-cli".to_owned(),
                    vec![("b 1.0.0".to_owned(), "std".to_owned())],
                ),
            ],
        };
        let text = resolved.written().expect("written");
        assert_eq!(
            text,
            format!(
                "{HEAD}inputs\t00000000000000ff\nworkspace\ta 0.1.0\t-\natomos-cli\tb 1.0.0\tstd\n"
            )
        );
        assert!(HEAD.lines().all(|line| line.starts_with("# ")));
        assert_eq!(read(&text), Ok(resolved));
    }

    /// Verifies: REQ-CI-6087. Technique: partition over a row's fields --
    /// an empty one, one holding a tab. Oracle: specification (IANA's
    /// `text/tab-separated-values`: a field holds no tab, and this file's
    /// every field is written, [`NONE`] where a crate has no feature on).
    #[test]
    fn a_row_the_file_cannot_hold_is_never_written() {
        for (package, features, refused) in [
            ("a 0.1.0", "", Unwritable::Empty("features")),
            ("a\t0.1.0", "-", Unwritable::Separator("crate")),
        ] {
            let resolved = Resolved {
                inputs: 0,
                roots: vec![(
                    "workspace".to_owned(),
                    vec![(package.to_owned(), features.to_owned())],
                )],
            };
            assert_eq!(resolved.written(), Err(refused), "{package:?} {features:?}");
        }
    }

    #[test]
    fn what_the_file_cannot_mean_is_refused_by_its_line() {
        // Technique: error guessing, one case a refusal; oracle: the line
        // and the form said.
        let row = "workspace\ta 1.0.0\t-";
        let inputs = "inputs\t0000000000000001";
        for (text, line, form) in [
            (format!("{inputs}\n{inputs}\n"), 2, "a second inputs line"),
            (
                "inputs\t00000000000000FF\n".to_owned(),
                1,
                "an inputs line that is no sixteen lowercase hexadecimal digits",
            ),
            (
                "inputs\t+0000000000000ff\n".to_owned(),
                1,
                "an inputs line that is no sixteen lowercase hexadecimal digits",
            ),
            (
                format!("{inputs}\nworkspace\t\t-\n"),
                2,
                "a row with an empty field",
            ),
            (
                format!("{inputs}\nworkspace\ta 1.0.0\t-\r"),
                2,
                "a row with a control character",
            ),
            (
                format!("{inputs}\nworkspace\ta 1.0.0\t-\u{1}\n"),
                2,
                "a row with a control character",
            ),
            (
                format!("{inputs}\n{row}\natomos-cli\ta 1.0.0\t-\n{row}\n"),
                4,
                "a root whose rows are not all together",
            ),
            (
                format!("{inputs}\n\n"),
                2,
                "a line that is neither the inputs nor a root's row of three fields",
            ),
            (format!("{row}\n"), 2, "a file without its inputs line"),
        ] {
            assert_eq!(
                read(&text),
                Err(Refused::Line {
                    line,
                    text: text.lines().nth(line - 1).unwrap_or_default().to_owned(),
                    form,
                }),
                "{text:?}"
            );
        }
    }

    #[test]
    fn the_inputs_are_the_manifests_and_the_lock_each_path_and_bytes_framed() {
        // Technique: known answer; oracle: the framing as specified --
        // paths in their bytes' order, a member named twice hashed once.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-epoch-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        std::fs::create_dir_all(root.join("crates/a")).expect("made");
        for (name, text) in [
            ("Cargo.toml", "w"),
            ("Cargo.lock", "l"),
            ("crates/a/Cargo.toml", "a"),
        ] {
            std::fs::write(root.join(name), text).expect("written");
        }
        let mut expected = START;
        for (name, text) in [
            ("Cargo.lock", "l"),
            ("Cargo.toml", "w"),
            ("crates/a/Cargo.toml", "a"),
        ] {
            expected = field(text.as_bytes(), field(name.as_bytes(), expected));
        }
        let members = [PathBuf::from("crates/a"), PathBuf::from("crates/a")];
        assert_eq!(inputs(root, &members).expect("hashed"), expected);
        let missing = inputs(root, &[PathBuf::from("crates/gone")]).expect_err("no manifest");
        assert!(
            atomos_error::said(&missing).ends_with(
                "crates/gone/Cargo.toml cannot be read: No such file or directory (os error 2)"
            ),
            "{}",
            atomos_error::said(&missing)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn rows_written_as_the_writer_writes_them_read_back(
            inputs in prop::num::u64::ANY,
            roots in prop::collection::vec(
                prop::collection::vec(("[a-z_-]{1,8} [0-9]\\.[0-9]", "-|[a-z_,]{1,12}"), 1..6),
                0..4,
            ),
        ) {
            let roots: Vec<(String, Vec<(String, String)>)> = roots
                .into_iter()
                .enumerate()
                .map(|(at, rows)| (format!("root-{at}"), rows))
                .collect();
            let mut text = format!("inputs\t{inputs:016x}\n");
            for (root, rows) in &roots {
                for (package, features) in rows {
                    let _ = writeln!(text, "{root}\t{package}\t{features}");
                }
            }
            let resolved = Resolved { inputs, roots };
            prop_assert_eq!(read(&text), Ok(resolved.clone()));
            prop_assert_eq!(resolved.written(), Ok(format!("{HEAD}{text}")));
        }
    }
}
