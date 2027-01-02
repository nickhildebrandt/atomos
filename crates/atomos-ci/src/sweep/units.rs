// SPDX-License-Identifier: Apache-2.0

//! What a profile directory holds, read as the sweep judges it: its units
//! (`build/<package>/<hash>/`, cargo 1.100's layout), each by its
//! fingerprints, and their incremental states (`incremental/<crate>-<id>/`),
//! each by its newest finished session. No symbolic link is followed: a link
//! where a unit, a package, a state or a fingerprint should be is read as
//! what it is, never as what it points to.

use std::collections::BTreeSet;
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::Machine;

/// What of a fingerprint's record names a unit's slot. Not `deps` (a
/// changed graph is what supersedes), not `rustc` (nor does a new
/// toolchain), not `local` and `declared_features`; and not `profile`, the
/// hash into which cargo folds the profile's settings and the workspace's
/// lint table, so that a landing that changes a lint or a profile gives
/// each member's units a new one, and no unit of before it would ever be
/// superseded: of 2,129 pairs of units of one stem built from two heads of
/// `develop` more than an hour apart, 2,079 differed in it alone
/// (measurement 0096, amended 2027-01-01). In one build of the workspace's
/// tests no two units differed in it and nothing else (none of 4,964
/// slots). The hash holds the unit's compile mode as well, which the stem
/// does not say of a check and a build of one target; that the slot takes
/// from what the compiler wrote instead ([`metadata_only`]). It holds the
/// link-time optimization a library is built for, and `cargo rustc`'s
/// extra arguments, which nothing here tells apart: where one directory
/// builds a member's library for a program's optimization and, more than
/// an hour apart, for a test without it -- the password lists' `cargo test
/// --release` beside the release programs in `target/release` -- one build
/// of it may go and be compiled again once a head.
pub const SLOT_FIELDS: [&str; 6] = [
    "features",
    "target",
    "path",
    "compile_kind",
    "rustflags",
    "config",
];

/// Whether a unit holds what a check writes -- `cargo check`, clippy, the
/// dependencies of a documented crate -- rather than a build: its `out/`
/// holds a crate's metadata (`.rmeta`) and nothing only a build writes --
/// a library (`.rlib`, or a dynamic or static one) or a program (a file
/// without an extension). What else a check leaves beside its metadata,
/// dependency lists (`.d`) or the long type names a diagnostic shortened
/// (`.long-type-<n>.txt`), does not make it a build. One directory holds
/// both of a target, a check and a build of it in the same fingerprint's
/// stem (clippy's and the tests' in a lane's `target/debug`), each read by
/// other runs; so they are two slots, as the profile's hash kept them
/// apart, and neither supersedes the other. A link where `out/` should be
/// says nothing.
#[must_use]
pub fn metadata_only(unit: &Path) -> bool {
    let names = listing(&unit.join("out"));
    names.iter().any(|name| extension(name) == Some("rmeta"))
        && !names.iter().any(|name| {
            matches!(
                extension(name),
                None | Some("rlib" | "so" | "a" | "dylib" | "dll" | "lib" | "exe" | "wasm")
            )
        })
}

/// A file name's extension, as rustc writes it: in lower case alone.
fn extension(name: &str) -> Option<&str> {
    Path::new(name).extension()?.to_str()
}

/// The fingerprint of a build script's run, which invokes no compiler.
pub const RUN: &str = "run-build-script-build-script-build";

/// A unit of a profile directory.
#[derive(Debug, Clone, PartialEq)]
pub struct Unit {
    /// Its directory.
    pub path: PathBuf,
    /// Its slot: its package, whether it is a check ([`metadata_only`]),
    /// and, for each fingerprint, the stem and the record's slot fields;
    /// `None` where a record could not be read, which no unit supersedes.
    pub slot: Option<String>,
    /// When a build last read it, by the file system's account: its
    /// fingerprints' newest access or modification.
    pub read: f64,
    /// When it was last compiled: its fingerprints' newest modification.
    pub compiled: f64,
    /// Its fingerprints, armed when it is kept.
    pub signals: Vec<PathBuf>,
    /// Whether it has a fingerprint: a build stopped in it otherwise.
    pub complete: bool,
    /// A workspace member's, whose units alone may be superseded.
    pub member: bool,
    /// When cargo last invoked the compiler for it; `None` for a build
    /// script's run, which invokes none.
    pub invoked: Option<f64>,
    /// The crate names its targets may have.
    pub crates: BTreeSet<String>,
    /// Its last build failed: a fingerprint cargo emptied before compiling.
    pub failed: bool,
}

impl Unit {
    /// A unit judged by its age alone: `when` it was last touched.
    fn aged(path: &Path, when: f64, complete: bool, member: bool) -> Self {
        Self {
            path: path.to_owned(),
            slot: None,
            read: when,
            compiled: when,
            signals: Vec::new(),
            complete,
            member,
            invoked: None,
            crates: BTreeSet::new(),
            failed: false,
        }
    }
}

/// A unit's incremental state.
#[derive(Debug, Clone, PartialEq)]
pub struct State {
    /// Its directory.
    pub path: PathBuf,
    /// The crate it is of, as its name begins.
    pub crate_name: String,
    /// When it was last compiled into: its newest modification.
    pub end: f64,
    /// Its newest finished session's start and end; `None` where a session
    /// is unfinished or none is there.
    pub session: Option<(f64, f64)>,
}

/// The status of a path itself, never what a link points to.
#[must_use]
pub fn status(path: &Path) -> Option<Metadata> {
    std::fs::symlink_metadata(path).ok()
}

/// Whether `path` is a directory, and not a link to one.
#[must_use]
pub fn is_directory(path: &Path) -> bool {
    status(path).is_some_and(|status| status.file_type().is_dir())
}

/// Whether `path` is a regular file, and not a link to one.
#[must_use]
pub fn is_file(path: &Path) -> bool {
    status(path).is_some_and(|status| status.file_type().is_file())
}

/// The names in a directory that is not a link, in order; none otherwise.
pub fn listing(path: &Path) -> Vec<String> {
    if !is_directory(path) {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Every entry beneath `path`, depth first, no link followed: each path
/// with its status.
#[must_use]
pub fn walk(path: &Path) -> Vec<(PathBuf, Metadata)> {
    let mut found = Vec::new();
    let mut pending = vec![path.to_owned()];
    while let Some(directory) = pending.pop() {
        for (_, entry, status) in entries(&directory) {
            if status.file_type().is_dir() {
                pending.push(entry.clone());
            }
            found.push((entry, status));
        }
    }
    found
}

/// The entries of a directory that is not a link, in order, each by its
/// name, its path and its status: those still there once their status is
/// asked, as a build may remove one meanwhile.
#[must_use]
pub fn entries(directory: &Path) -> Vec<(String, PathBuf, Metadata)> {
    listing(directory)
        .into_iter()
        .filter_map(|name| {
            let entry = directory.join(&name);
            status(&entry).map(|found| (name, entry, found))
        })
        .collect()
}

/// The newest modification time in a tree, its root included, as `machine`
/// gives the times.
pub fn newest(path: &Path, machine: &dyn Machine) -> f64 {
    let own = status(path).map_or(0.0, |status| machine.times(path, &status).1);
    walk(path)
        .iter()
        .map(|(entry, status)| machine.times(entry, status).1)
        .fold(own, f64::max)
}

/// Every crate name a fingerprint's stem, `<kind>-<target>`, may name: what
/// follows any of its hyphens, hyphens as underscores. The kinds have
/// hyphens of their own (`test-integration-test-`), so the split is not
/// certain; a name too many only adds doubt.
#[must_use]
pub fn crates_of(stem: &str) -> BTreeSet<String> {
    let parts: Vec<&str> = stem.split('-').collect();
    (1..parts.len())
        .map(|index| parts[index..].join("_"))
        .collect()
}

/// The slot fields of a fingerprint's record, as its text says them; `None`
/// where it is no JSON object.
fn slot_of(stem: &str, text: &str) -> Option<String> {
    let record: atomos_json::Value = atomos_json::from_str(text).ok()?;
    let fields = record.as_object()?;
    let said: Vec<String> = SLOT_FIELDS
        .iter()
        // A value's members are written in their names' order, as the map
        // of atomos-json holds them: two records equal in what they say are
        // equal in text.
        .map(|name| {
            fields
                .get(*name)
                .unwrap_or(&atomos_json::Value::Null)
                .to_string()
        })
        .collect();
    Some(format!("{stem}\t{}", said.join("\t")))
}

/// The text of a regular file, never through a link.
fn text_of(path: &Path) -> Option<String> {
    if !is_file(path) {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

/// The unit at `build/<package>/<hash>/`, by its fingerprints.
pub fn unit(path: &Path, package: &str, members: &BTreeSet<String>, machine: &dyn Machine) -> Unit {
    let fingerprint = path.join("fingerprint");
    let names: BTreeSet<String> = listing(&fingerprint).into_iter().collect();
    let stems: Vec<&str> = names
        .iter()
        .filter_map(|name| name.strip_suffix(".json"))
        .filter(|stem| names.contains(*stem))
        .collect();
    let member = members.contains(package);
    if stems.is_empty() {
        return Unit::aged(path, newest(path, machine), false, false);
    }
    let (mut signals, mut keys, mut crates) = (Vec::new(), Vec::new(), BTreeSet::new());
    let (mut read, mut compiled) = (f64::MIN, f64::MIN);
    let (mut certain, mut failed) = (true, false);
    for stem in stems {
        let signal = fingerprint.join(stem);
        let Some(found) = status(&signal).filter(|found| found.file_type().is_file()) else {
            certain = false;
            continue;
        };
        let (accessed, modified) = machine.times(&signal, &found);
        read = read.max(accessed.max(modified));
        compiled = compiled.max(modified);
        failed |= found.size() == 0;
        crates.extend(crates_of(stem));
        signals.push(signal);
        match text_of(&fingerprint.join(format!("{stem}.json")))
            .and_then(|text| slot_of(stem, &text))
        {
            Some(key) => keys.push(key),
            None => certain = false,
        }
    }
    if signals.is_empty() {
        // Fingerprints that are not files: a unit kept, judged by age.
        return Unit::aged(path, newest(path, machine), true, member);
    }
    keys.sort();
    let stamp = fingerprint.join("invoked.timestamp");
    let invoked = status(&stamp)
        .filter(|found| found.file_type().is_file())
        .map(|found| machine.times(&stamp, &found).1);
    Unit {
        path: path.to_owned(),
        slot: certain.then(|| {
            let mode = if metadata_only(path) {
                "check"
            } else {
                "build"
            };
            format!("{package}\t{mode}\n{}", keys.join("\n"))
        }),
        read,
        compiled,
        signals,
        complete: true,
        member,
        invoked,
        crates,
        failed,
    }
}

/// Whether a name of `build/` is a package's directory of cargo 1.99's
/// layout, `<crate>-<hash>`, sixteen hexadecimal digits.
#[must_use]
pub fn former_build(name: &str) -> bool {
    name.rsplit_once('-')
        .is_some_and(|(crate_name, hash)| !crate_name.is_empty() && is_hash(hash))
}

/// Whether a name is a unit's hash: sixteen lowercase hexadecimal digits.
#[must_use]
pub fn is_hash(name: &str) -> bool {
    name.len() == 16
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Every unit of a profile directory; no link followed.
pub fn units(profile: &Path, members: &BTreeSet<String>, machine: &dyn Machine) -> Vec<Unit> {
    let build = profile.join("build");
    let mut found = Vec::new();
    for package in listing(&build) {
        let directory = build.join(&package);
        if former_build(&package) || !is_directory(&directory) {
            continue;
        }
        for name in listing(&directory) {
            if is_hash(&name) && is_directory(&directory.join(&name)) {
                found.push(unit(&directory.join(&name), &package, members, machine));
            }
        }
    }
    found
}

/// A session's name, `s-<start>-<random>-<rest>`: its start in base 36
/// microseconds and whether it finished, where it is one.
fn session(name: &str) -> Option<(u64, bool)> {
    let fields: Vec<&str> = name.strip_prefix("s-")?.split('-').collect();
    let alphanumeric = |field: &str| {
        !field.is_empty()
            && field
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase())
    };
    match fields.as_slice() {
        [start, random, rest] if fields.iter().all(|field| alphanumeric(field)) => {
            let _ = random;
            let started = u64::from_str_radix(start, 36).ok()?;
            Some((started, *rest != "working"))
        }
        _ => None,
    }
}

/// Each unit's incremental state, with its newest finished session.
pub fn incremental_states(profile: &Path, machine: &dyn Machine) -> Vec<State> {
    let directory = profile.join("incremental");
    let mut found = Vec::new();
    for name in listing(&directory) {
        let path = directory.join(&name);
        let Some((crate_name, _)) = name.rsplit_once('-') else {
            continue;
        };
        let Some(own) = status(&path).filter(|own| own.file_type().is_dir()) else {
            continue;
        };
        let mut end = machine.times(&path, &own).1;
        let (mut finished, mut unfinished) = (Vec::new(), false);
        for (entry, at, entry_status) in entries(&path) {
            let when = machine.times(&at, &entry_status).1;
            end = end.max(when);
            if !entry_status.file_type().is_dir() || !entry.starts_with("s-") {
                continue;
            }
            match session(&entry) {
                Some((started, true)) => finished.push((started, when)),
                _ => unfinished = true,
            }
        }
        let newest = finished
            .iter()
            .copied()
            .max_by(|left, right| left.0.cmp(&right.0).then(left.1.total_cmp(&right.1)));
        #[expect(
            clippy::cast_precision_loss,
            reason = "a session's start in microseconds since 1970 is far below 2^52"
        )]
        let session = newest
            .filter(|_| !unfinished)
            .map(|(started, ended)| (started as f64 / 1e6, ended));
        found.push(State {
            path,
            crate_name: crate_name.to_owned(),
            end,
            session,
        });
    }
    found
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::os::unix::fs::PermissionsExt;

    use super::{
        crates_of, former_build, incremental_states, is_hash, listing, metadata_only, session,
        slot_of, unit,
    };
    use crate::sweep::System;

    /// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
    /// A unit is a check where its `out/` holds metadata and nothing only a
    /// build writes, as clippy's and `cargo check`'s do, a diagnostic's
    /// shortened type names beside it; a library, a program, no metadata,
    /// no `out/` or a link in its place is a build's.
    #[test]
    fn a_unit_is_a_check_where_it_wrote_metadata_alone() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let cases: [(&str, &[&str], bool); 9] = [
            ("check", &["libsweep-1.rmeta", "sweep-1.d"], true),
            ("rmeta", &["libsweep-1.rmeta"], true),
            (
                "shortened",
                &["libsweep-1.rmeta", "sweep-1.d", "sweep-1.long-type-1.txt"],
                true,
            ),
            ("dynamic", &["libsweep-1.rmeta", "libsweep-1.so"], false),
            ("beside", &["libsweep-1.rmeta", "sweep-1"], false),
            (
                "library",
                &["libsweep-1.rlib", "libsweep-1.rmeta", "sweep-1.d"],
                false,
            ),
            ("program", &["sweep-1", "sweep-1.d"], false),
            ("lists", &["sweep-1.d"], false),
            ("empty", &[], false),
        ];
        for (name, files, check) in cases {
            let out = directory.path().join(name).join("out");
            std::fs::create_dir_all(&out).expect("made");
            for file in files {
                std::fs::write(out.join(file), b"").expect("written");
            }
            assert_eq!(metadata_only(&directory.path().join(name)), check, "{name}");
        }
        assert!(!metadata_only(&directory.path().join("none")));
        let linked = directory.path().join("linked");
        std::fs::create_dir(&linked).expect("made");
        std::os::unix::fs::symlink(directory.path().join("check/out"), linked.join("out"))
            .expect("linked");
        assert!(!metadata_only(&linked), "a link's target is not read");
    }

    /// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
    /// A stem names every crate its hyphens may part: what follows each.
    #[test]
    fn a_stem_names_what_follows_each_of_its_hyphens() {
        let crates: Vec<String> = crates_of("test-integration-test-atomos-a")
            .into_iter()
            .collect();
        assert_eq!(
            crates,
            [
                "a",
                "atomos_a",
                "integration_test_atomos_a",
                "test_atomos_a"
            ]
        );
        assert!(crates_of("lib").is_empty());
    }

    /// Verifies: REQ-CI-34. Technique: boundary. Oracle: specification.
    /// A unit's hash is sixteen lowercase hexadecimal digits, and a package
    /// of cargo 1.99's layout a crate's name followed by one.
    #[test]
    fn a_hash_is_sixteen_hexadecimal_digits_and_a_former_package_ends_in_one() {
        assert!(is_hash("fedcba987654321f"));
        assert!(!is_hash("fedcba987654321"));
        assert!(!is_hash("fedcba987654321F"));
        assert!(!is_hash("fedcba987654321g"));
        assert!(former_build("x-fedcba987654321f"));
        assert!(former_build("atomos-a-fedcba987654321f"));
        assert!(!former_build("-fedcba987654321f"));
        assert!(!former_build("atomos-a"));
        assert!(!former_build("fedcba987654321f"));
    }

    /// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
    /// A session's name says its start in base 36 and whether it finished;
    /// any other name is none.
    #[test]
    fn a_session_s_name_says_its_start_and_whether_it_finished() {
        assert_eq!(session("s-z-1a2b-0000"), Some((35, true)));
        assert_eq!(session("s-10-1a2b-working"), Some((36, false)));
        assert_eq!(session("s-10-1a2b"), None);
        assert_eq!(session("s-1-2-3-4"), None);
        assert_eq!(session("s--1a2b-0"), None);
        assert_eq!(session("s-A-1a2b-0"), None);
        assert_eq!(session("t-1-1a2b-0"), None);
        assert_eq!(session("s-zzzzzzzzzzzzzzzzzz-1-0"), None);
    }

    /// Verifies: REQ-CI-34. Technique: metamorphic. Oracle: invariant.
    /// A record's slot is the same whatever order its objects' keys come
    /// in, and fields it does not name read as null, its profile's hash
    /// not read; what is no object has none.
    #[test]
    fn a_slot_is_what_the_record_says_whatever_its_order() {
        let one = slot_of("s", r#"{"features":"[]","config":{"b":1,"a":[2,3]}}"#);
        let other = slot_of("s", r#"{"config":{"a":[2,3],"b":1},"features":"[]"}"#);
        assert_eq!(one, other);
        assert_eq!(
            one.as_deref(),
            Some("s\t\"[]\"\tnull\tnull\tnull\tnull\t{\"a\":[2,3],\"b\":1}")
        );
        assert_eq!(
            slot_of("s", r#"{"features":"[]","profile":1}"#),
            slot_of("s", r#"{"features":"[]","profile":2}"#),
            "a profile's hash alone names no slot"
        );
        assert_eq!(slot_of("s", "{"), None);
        assert_eq!(slot_of("s", "[1]"), None);
    }

    /// Verifies: REQ-CI-34. Technique: fault-injection. Oracle: specification.
    /// A directory that cannot be read lists nothing: the
    /// sweep judges nothing in it, rather than guessing.
    #[test]
    fn a_directory_that_cannot_be_read_lists_nothing() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let closed = directory.path().join("closed");
        std::fs::create_dir_all(closed.join("inside")).expect("made");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the directory it just made to provoke a refusal"
        )]
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).expect("closed");
        let listed = listing(&closed);
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens the directory it made again"
        )]
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).expect("opened");
        assert_eq!(listed, Vec::<String>::new());
        assert_eq!(listing(&closed), ["inside"]);
    }

    /// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
    /// A fingerprint whose record is no file gives its unit no slot, so that
    /// nothing supersedes it.
    #[test]
    fn a_record_that_is_no_file_gives_its_unit_no_slot() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let fingerprint = directory.path().join("fingerprint");
        std::fs::create_dir_all(fingerprint.join("lib-atomos_a.json")).expect("made");
        std::fs::write(fingerprint.join("lib-atomos_a"), [0_u8; 16]).expect("written");
        let members = BTreeSet::from(["atomos-a".to_owned()]);
        let found = unit(directory.path(), "atomos-a", &members, &System);
        assert!(
            found.complete && found.member && found.slot.is_none(),
            "{found:?}"
        );
        assert_eq!(found.invoked, None);
    }

    /// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
    /// An incremental state is a directory named `<crate>-<id>`; of two
    /// finished sessions begun at one moment the later finished is its
    /// newest; an entry named otherwise is none.
    #[test]
    fn a_state_is_a_crate_s_directory_and_its_newest_session_the_latest() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let incremental = directory.path().join("incremental");
        let state = incremental.join("atomos_a-0aaaa");
        for session in ["s-1-1a2b-0", "s-1-3c4d-0"] {
            std::fs::create_dir_all(state.join(session)).expect("made");
        }
        std::fs::create_dir_all(incremental.join("nohyphen")).expect("made");
        std::fs::write(incremental.join("atomos_b-0aaaa"), "").expect("written");
        let set = |name: &str, seconds: u64| {
            std::fs::File::open(state.join(name))
                .and_then(|file| {
                    file.set_modified(
                        std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds),
                    )
                })
                .expect("set");
        };
        set("s-1-1a2b-0", 2000);
        set("s-1-3c4d-0", 1000);
        let states = incremental_states(directory.path(), &System);
        assert_eq!(states.len(), 1, "{states:?}");
        assert_eq!(states[0].crate_name, "atomos_a");
        assert_eq!(states[0].session, Some((1e-6, 2000.0)));
    }
}
