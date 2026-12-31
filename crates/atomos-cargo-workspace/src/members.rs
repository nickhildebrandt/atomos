// SPDX-License-Identifier: Apache-2.0

//! The workspace's members as Cargo finds them from the root manifest's
//! `members` and `exclude`: what a build script that reads the workspace
//! without running Cargo (§3) must take for its members, or the crates it
//! watches and hashes would not be Cargo's.
//!
//! Cargo (`WorkspaceRootConfig::members_paths` and `find_members`, read
//! against `cargo metadata` over fixtures of each case in atomos-ci's
//! features tests) takes each entry of `members` in its order, joined to
//! the root, and expands it as a pattern of paths: `*` any run of
//! characters within one name, `?` one character, `[...]` one of a set,
//! `[!...]` one outside it, `**` any number of directories between -- last,
//! every directory beneath, not the one it stands in -- a name's leading
//! dot matched like any character, `..` the directory above. An entry that
//! finds nothing stands for itself; of what one finds, the directories are
//! taken, each pattern's in the order of their names' bytes, component by
//! component. Each is made plain (`.` dropped, `..` taken back), and one
//! taken twice is the member it was the first time. A member whose manifest
//! lies beneath a path `exclude` names -- as written, joined to the root,
//! whole names, `..` not taken back, not a pattern -- is no member, unless
//! it lies beneath an entry of `members` taken the same way. Every other
//! must hold a manifest, or Cargo stops; so does this.
//!
//! A crate the members do not name but a member depends on by its path,
//! which Cargo makes a member too, is not followed: the workspace takes
//! every crate from `[workspace.dependencies]`, and a member is named by
//! `members` (§5d rule 2). A member found anew changes the lock, which a
//! build script reading this watches, so it is read again.
//!
//! The members are found on a disk ([`found`]) or in any other listing of
//! a tree's directories ([`found_in`]): the repository's move reads the
//! members of a tree it holds in memory by the same rules.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use atomos_cargo::Unread;

use crate::manifest::Manifest;

/// Why the members cannot be found as Cargo finds them.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A directory a pattern reads that cannot be read.
    #[error(transparent)]
    Unread(#[from] Unread),
    /// An entry of `members` that is no pattern Cargo reads.
    #[error("the member {member:?} is no pattern Cargo reads: {why}")]
    Pattern {
        /// The entry, as written.
        member: String,
        /// What is wrong with it.
        why: &'static str,
    },
    /// A member without a manifest, which Cargo refuses to load.
    #[error("{} is a member, by {member:?}, and holds no Cargo.toml", path.display())]
    Unmanifested {
        /// The entry of `members` that names it, as written.
        member: String,
        /// The member's directory, from the root.
        path: PathBuf,
    },
}

/// A tree's directories as the members are found in them: its root, which
/// every path from it is joined to, and what lies at a path so joined.
pub trait Listing {
    /// The directory every path is joined to.
    fn root(&self) -> &Path;
    /// The names in the directory `directory`, in their bytes' order; none
    /// where it is no directory.
    ///
    /// # Errors
    ///
    /// [`Unread`] where the directory cannot be read.
    fn names(&self, directory: &Path) -> Result<Vec<OsString>, Unread>;
    /// Whether `path` is a directory.
    fn is_directory(&self, path: &Path) -> bool;
    /// Whether `path` is a file.
    fn is_file(&self, path: &Path) -> bool;
}

/// The directories of the disk beneath a root.
struct OnDisk<'a>(&'a Path);

impl Listing for OnDisk<'_> {
    fn root(&self) -> &Path {
        self.0
    }

    fn names(&self, directory: &Path) -> Result<Vec<OsString>, Unread> {
        if !directory.is_dir() {
            return Ok(Vec::new());
        }
        let unread = |source| Unread {
            path: directory.to_owned(),
            source,
        };
        let mut names = Vec::new();
        for entry in std::fs::read_dir(directory).map_err(unread)? {
            names.push(entry.map_err(unread)?.file_name());
        }
        names.sort();
        Ok(names)
    }

    fn is_directory(&self, path: &Path) -> bool {
        path.is_dir()
    }

    fn is_file(&self, path: &Path) -> bool {
        path.is_file()
    }
}

/// The members of the workspace at `root` whose manifest is `manifest`,
/// each its directory from `root`, in Cargo's order.
///
/// # Errors
///
/// [`Error::Pattern`] for an entry that is no pattern, [`Error::Unread`]
/// for a directory a pattern reads that cannot be read, and
/// [`Error::Unmanifested`] for a member that holds no manifest.
pub fn found(root: &Path, manifest: &Manifest) -> Result<Vec<PathBuf>, Error> {
    found_in(&OnDisk(root), manifest)
}

/// The members of the workspace whose directories `listing` lists and
/// whose manifest is `manifest`, each its directory from the listing's
/// root, in Cargo's order: [`found`] of any tree.
///
/// # Errors
///
/// As [`found`]'s.
pub fn found_in(listing: &dyn Listing, manifest: &Manifest) -> Result<Vec<PathBuf>, Error> {
    let root = listing.root();
    // Cargo's `is_excluded`: the member's manifest beneath the path as
    // written, joined to the root.
    let beneath = |paths: &[String], manifest: &Path| {
        paths
            .iter()
            .any(|path| manifest.starts_with(root.join(path)))
    };
    let mut members: Vec<PathBuf> = Vec::new();
    for member in &manifest.members {
        let matched = expanded(listing, Path::new(member), member)?;
        let taken = if matched.is_empty() {
            vec![plain(Path::new(member))]
        } else {
            matched
                .into_iter()
                .filter(|path| listing.is_directory(&root.join(path)))
                .map(|path| plain(&path))
                .collect()
        };
        for path in taken {
            let manifest_path = root.join(&path).join("Cargo.toml");
            let outside = beneath(&manifest.excluded, &manifest_path)
                && !beneath(&manifest.members, &manifest_path);
            if outside || members.contains(&path) {
                continue;
            }
            if !listing.is_file(&manifest_path) {
                return Err(Error::Unmanifested {
                    member: member.clone(),
                    path,
                });
            }
            members.push(path);
        }
    }
    Ok(members)
}

/// `path` made plain as Cargo makes a path plain: `.` and empty names
/// dropped, `..` taking back the name before it.
fn plain(path: &Path) -> PathBuf {
    let mut plain = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir if plain.file_name().is_some() => {
                plain.pop();
            }
            Component::CurDir => {}
            other => plain.push(other),
        }
    }
    plain
}

/// Every path from `root` that `pattern` -- the entry `member` -- finds,
/// in the order Cargo takes them.
fn expanded(listing: &dyn Listing, pattern: &Path, member: &str) -> Result<Vec<PathBuf>, Error> {
    let root = listing.root();
    let refused = |why| Error::Pattern {
        member: member.to_owned(),
        why,
    };
    let mut found = vec![PathBuf::new()];
    let mut components = pattern.components().peekable();
    while let Some(component) = components.next() {
        let name = component.as_os_str().to_string_lossy();
        let next = if name == "**" {
            // Between names, no directory at all too; last, only those
            // beneath.
            let last = components.peek().is_none();
            let mut beneath = Vec::new();
            for path in &found {
                if !last {
                    beneath.push(path.clone());
                }
                beneath.extend(directories(listing, path)?);
            }
            beneath
        } else if name.contains("**") {
            return Err(refused("`**` is not a whole name"));
        } else if name.contains(['*', '?', '[']) {
            let parts = parts(&name).ok_or_else(|| refused("a `[` is never closed"))?;
            let mut matched = Vec::new();
            for path in &found {
                for entry in listing.names(&root.join(path))? {
                    if matches(&parts, &entry.to_string_lossy()) {
                        matched.push(path.join(entry));
                    }
                }
            }
            matched
        } else {
            found
                .iter()
                .map(|path| path.join(component.as_os_str()))
                .collect()
        };
        found = next;
    }
    found.retain(|path| {
        let path = root.join(path);
        listing.is_directory(&path) || listing.is_file(&path)
    });
    found.sort();
    found.dedup();
    Ok(found)
}

/// Every directory beneath `path` from the listing's root, at any depth.
fn directories(listing: &dyn Listing, path: &Path) -> Result<Vec<PathBuf>, Error> {
    let root = listing.root();
    let mut beneath = Vec::new();
    for name in listing.names(&root.join(path))? {
        let child = path.join(name);
        if listing.is_directory(&root.join(&child)) {
            beneath.extend(directories(listing, &child)?);
            beneath.push(child);
        }
    }
    Ok(beneath)
}

/// A part of a name's pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    /// One character, as written.
    Character(char),
    /// `?`: any one character.
    Any,
    /// `*`: any run of characters.
    Run,
    /// `[...]` or `[!...]`: one character of the ranges, or outside them.
    Set {
        /// Whether a character outside the ranges matches.
        negated: bool,
        /// Each range, its first and last character.
        ranges: Vec<(char, char)>,
    },
}

/// The parts of the name pattern `name`, or none where a `[` is never
/// closed.
fn parts(name: &str) -> Option<Vec<Part>> {
    let characters: Vec<char> = name.chars().collect();
    let mut parts = Vec::new();
    let mut at = 0;
    while let Some(&character) = characters.get(at) {
        at += 1;
        parts.push(match character {
            '?' => Part::Any,
            '*' => Part::Run,
            '[' => {
                let negated = characters.get(at) == Some(&'!');
                if negated {
                    at += 1;
                }
                // A `]` first in the set is one of its characters.
                let start = at;
                let mut ranges = Vec::new();
                loop {
                    let &first = characters.get(at)?;
                    if first == ']' && at > start {
                        at += 1;
                        break;
                    }
                    match (characters.get(at + 1), characters.get(at + 2)) {
                        (Some('-'), Some(&last)) if last != ']' => {
                            ranges.push((first, last));
                            at += 3;
                        }
                        _ => {
                            ranges.push((first, first));
                            at += 1;
                        }
                    }
                }
                Part::Set { negated, ranges }
            }
            other => Part::Character(other),
        });
    }
    Some(parts)
}

/// Whether `name` matches the pattern `parts`.
fn matches(parts: &[Part], name: &str) -> bool {
    let characters: Vec<char> = name.chars().collect();
    matched(parts, &characters)
}

/// Whether `characters` match `parts`, a run taking as few as it can first.
fn matched(parts: &[Part], characters: &[char]) -> bool {
    let Some((part, rest)) = parts.split_first() else {
        return characters.is_empty();
    };
    if *part == Part::Run {
        return (0..=characters.len()).any(|taken| matched(rest, &characters[taken..]));
    }
    characters
        .split_first()
        .is_some_and(|(&first, after)| part.takes(first) && matched(rest, after))
}

impl Part {
    /// Whether the part takes the one character `character`.
    fn takes(&self, character: char) -> bool {
        match self {
            Self::Character(written) => *written == character,
            Self::Any | Self::Run => true,
            Self::Set { negated, ranges } => {
                ranges
                    .iter()
                    .any(|&(low, high)| (low..=high).contains(&character))
                    != *negated
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{Error, found, matches, parts, plain};
    use crate::manifest::Manifest;

    /// A workspace in a directory of its own: each of `crates` a directory
    /// holding a manifest, each of `bare` one holding none, each of `files`
    /// a file.
    fn workspace(crates: &[&str], bare: &[&str], files: &[&str]) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a directory");
        for place in crates {
            std::fs::create_dir_all(root.path().join(place)).expect("made");
            std::fs::write(root.path().join(place).join("Cargo.toml"), "[package]\n")
                .expect("written");
        }
        for place in bare {
            std::fs::create_dir_all(root.path().join(place)).expect("made");
        }
        for file in files {
            std::fs::write(root.path().join(file), "").expect("written");
        }
        root
    }

    /// The members `members` and `exclude` find in `root`.
    fn members(root: &Path, members: &[&str], exclude: &[&str]) -> Result<Vec<PathBuf>, Error> {
        let manifest = Manifest {
            members: members.iter().map(|member| (*member).to_owned()).collect(),
            excluded: exclude.iter().map(|path| (*path).to_owned()).collect(),
            ..Manifest::default()
        };
        found(root, &manifest)
    }

    /// The paths `found` names, as text.
    fn named(found: &[PathBuf]) -> Vec<String> {
        found
            .iter()
            .map(|path| path.display().to_string())
            .collect()
    }

    /// Requirement: the members a build script reads are Cargo's (the
    /// coordinator's ruling of 2026-12-24 on the move's member globs).
    /// Technique: equivalence classes of Cargo's expansion -- a glob, its
    /// order, a hidden name, a file, a path and a glob naming one member,
    /// a path written with `.`, `..` and a trailing `/`, the move's own
    /// three globs, `**` between names and last, a range. Oracle: `cargo metadata` 1.100.1 over the same
    /// fixtures, whose members these are (atomos-ci's features tests hold
    /// the two to each other on every run).
    #[test]
    fn a_glob_finds_the_directories_with_a_manifest_in_cargo_s_order() {
        let root = workspace(
            &[
                "crates/b",
                "crates/a",
                "crates/.hidden",
                "crates/B",
                "crates/z",
            ],
            &[],
            &["crates/file.txt"],
        );
        let found = members(root.path(), &["crates/z", "crates/*"], &[]).expect("found");
        assert_eq!(
            named(&found),
            [
                "crates/z",
                "crates/.hidden",
                "crates/B",
                "crates/a",
                "crates/b"
            ]
        );
        let found = members(root.path(), &["./crates/a/", "crates/x/../b"], &[]).expect("found");
        assert_eq!(named(&found), ["crates/a", "crates/b"]);
        let moved = workspace(
            &[
                "crates/tools/atomos-a",
                "crates/desktop/apps/atomos-b",
                "crates/desktop/apps/clocks/atomos-c",
                "crates/desktop/apps/atomos-a-x",
            ],
            &["crates/tools/data"],
            &[],
        );
        let globs = [
            "crates/*/atomos-*",
            "crates/*/*/atomos-*",
            "crates/*/*/*/atomos-*",
        ];
        assert_eq!(
            named(&members(moved.path(), &globs, &[]).expect("found")),
            [
                "crates/tools/atomos-a",
                "crates/desktop/apps/atomos-a-x",
                "crates/desktop/apps/atomos-b",
                "crates/desktop/apps/clocks/atomos-c",
            ]
        );
        let deep = workspace(&["c/atomos-a", "c/d/atomos-e", "c/d/f/atomos-g"], &[], &[]);
        assert_eq!(
            named(&members(deep.path(), &["c/**/atomos-*"], &[]).expect("found")),
            ["c/atomos-a", "c/d/atomos-e", "c/d/f/atomos-g"]
        );
        // Last, `**` is every directory beneath, not `c` itself, which
        // holds no manifest.
        assert_eq!(
            named(&members(deep.path(), &["c/**"], &["c/d"]).expect("found")),
            ["c/atomos-a"]
        );
        let ranged = workspace(&["c/a", "c/b", "c/cc", "c/d"], &[], &[]);
        assert_eq!(
            named(&members(ranged.path(), &["c/[a-c]*"], &[]).expect("found")),
            ["c/a", "c/b", "c/cc"]
        );
    }

    /// Requirement: as above. Technique: equivalence classes of `exclude`
    /// -- a directory and what lies beneath it, a name that only begins
    /// like it, a pattern (which excludes nothing), a directory with no
    /// manifest, an excluded directory a member names by its path, and
    /// each of these written through `..`.
    /// Oracle: `cargo metadata` 1.100.1, as above.
    #[test]
    fn an_excluded_directory_gives_no_member_but_one_named_by_its_path() {
        let root = workspace(
            &["crates/a", "crates/ab", "crates/x", "crates/g/a"],
            &["crates/empty"],
            &[],
        );
        assert_eq!(
            named(
                &members(
                    root.path(),
                    &["crates/*"],
                    &["crates/x", "crates/empty/", "./crates/g"]
                )
                .expect("found")
            ),
            ["crates/a", "crates/ab"]
        );
        assert_eq!(
            named(&members(root.path(), &["crates/*/*"], &["crates/g"]).expect("found")),
            Vec::<String>::new()
        );
        assert_eq!(
            named(
                &members(
                    root.path(),
                    &["crates/x", "crates/a*"],
                    &["crates/x", "crates/a"]
                )
                .expect("found")
            ),
            ["crates/x", "crates/ab"]
        );
        assert_eq!(
            named(&members(root.path(), &["crates/a"], &["crates/*"]).expect("found")),
            ["crates/a"]
        );
        // `exclude` and the paths that override it are taken as written:
        // through `..`, they name no member's manifest.
        let bare = ["crates/empty", "crates/g"];
        assert_eq!(
            named(
                &members(
                    root.path(),
                    &["crates/*"],
                    &[&["crates/x/../a"][..], &bare].concat()
                )
                .expect("found")
            ),
            ["crates/a", "crates/ab", "crates/x"]
        );
        assert_eq!(
            named(
                &members(
                    root.path(),
                    &["crates/x/../a", "crates/*"],
                    &[&["crates/a"][..], &bare].concat()
                )
                .expect("found")
            ),
            ["crates/ab", "crates/x"]
        );
        assert_eq!(
            named(
                &members(
                    root.path(),
                    &["crates/x/../*"],
                    &[&["crates/x"][..], &bare].concat()
                )
                .expect("found")
            ),
            ["crates/a", "crates/ab"]
        );
    }

    /// Requirement: a member Cargo cannot load is refused here as Cargo
    /// refuses it. Technique: fault injection -- a glob finding a directory
    /// without a manifest, a glob finding nothing (Cargo takes it for a
    /// path), a path naming nothing, a pattern Cargo cannot read, and a
    /// directory that cannot be read. Oracle: specification, by Cargo's
    /// refusals of the same.
    #[test]
    fn a_member_cargo_cannot_load_is_refused_with_its_entry() {
        let root = workspace(&["crates/a", "closed/a"], &["crates/empty"], &[]);
        for (entry, path) in [
            ("crates/*", "crates/empty"),
            ("nothing/*", "nothing/*"),
            ("crates/gone", "crates/gone"),
        ] {
            let refused = members(root.path(), &[entry], &[]);
            assert!(
                matches!(&refused, Err(Error::Unmanifested { member, path: at }) if member == entry && at == Path::new(path)),
                "{entry}: {refused:?}"
            );
        }
        for (entry, why) in [
            ("crates/[ab", "a `[` is never closed"),
            ("crates/a**", "`**` is not a whole name"),
        ] {
            let refused = members(root.path(), &[entry], &[]).expect_err("refused");
            assert!(
                matches!(&refused, Error::Pattern { member, why: said } if member == entry && *said == why),
                "{refused:?}"
            );
            assert!(atomos_error::said(&refused).contains(why), "{refused:?}");
        }
        let closed = root.path().join("closed");
        std::fs::set_permissions(&closed, std::os::unix::fs::PermissionsExt::from_mode(0o000))
            .expect("closed");
        let refused = members(root.path(), &["closed/*"], &[]);
        std::fs::set_permissions(&closed, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("opened");
        let refused = refused.expect_err("refused");
        assert!(
            matches!(&refused, Error::Unread(unread) if unread.path == closed),
            "{refused:?}"
        );
        let crates = members(root.path(), &["crates/*"], &["crates/empty"]).expect("found");
        assert_eq!(named(&crates), ["crates/a"]);
        let unmanifested = members(root.path(), &["crates/*"], &[]).expect_err("refused");
        assert!(
            atomos_error::said(&unmanifested).ends_with("holds no Cargo.toml"),
            "{unmanifested:?}"
        );
    }

    /// Requirement: a name's pattern matches as Cargo's patterns match.
    /// Technique: equivalence classes of each part -- a character, `?`,
    /// `*` at each place, a set, its negation, a range, `]` first in a set
    /// -- each matching and not. Oracle: specification, the patterns Cargo
    /// reads (the `glob` crate's syntax).
    #[test]
    fn a_name_s_pattern_matches_as_cargo_s_patterns_match() {
        for (pattern, name, expected) in [
            ("a?", "a1", true),
            ("a?", "a", false),
            ("a?", "a12", false),
            ("*", "", true),
            ("*", ".hidden", true),
            ("a*b", "ab", true),
            ("a*b", "acdb", true),
            ("a*b", "acdbx", false),
            ("*-x", "q-x", true),
            ("[bx]*", "b2", true),
            ("[bx]*", "c2", false),
            ("[!b]z", "cz", true),
            ("[!b]z", "bz", false),
            ("[a-c]", "b", true),
            ("[a-c]", "d", false),
            ("[]a]", "]", true),
            ("[a-]", "-", true),
            ("atomos-*", "atomos-a", true),
            ("atomos-*", "atomo", false),
        ] {
            let parts = parts(pattern).expect("a pattern");
            assert_eq!(matches(&parts, name), expected, "{pattern} {name}");
        }
        assert_eq!(parts("[!"), None);
        assert_eq!(plain(Path::new("a/./b/../c/")), PathBuf::from("a/c"));
        assert_eq!(plain(Path::new("../a")), PathBuf::from("../a"));
    }
}
