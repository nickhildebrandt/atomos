// SPDX-License-Identifier: Apache-2.0

//! The crate's readers and its tree writer held to Git itself: a
//! repository made by `git`, its answers written by `git upload-pack` in
//! protocol version 2, as `git http-backend` hands them over HTTP, and its
//! packs of one object written by `git pack-objects`, each read by the
//! crate, every object compared with what `git cat-file` says it is. Every
//! difference is a finding. The product calls no Git.

use std::path::{Path, PathBuf};

use atomos_git_object::object::{self, Mode};
use atomos_git_object::{Kind, ObjectName, advertisement, answer, pack, request};
use atomos_testkit::run::Run;

/// The tag the repository's commit is released at.
const TAG: &str = "v2026-12-31";

/// The most bytes an object of the repository is taken at.
const MOST: u64 = 1 << 22;

/// The smart HTTP header `git http-backend` writes before an advertisement.
const SERVICE: &[u8] = b"001e# service=git-upload-pack\n0000";

/// `git <arguments>` in `at`, handed `input`, kept from every configuration
/// but the repository's own and speaking protocol version 2: what it wrote
/// on its standard output, once it ended well.
fn git(at: &Path, arguments: &[&str], input: &[u8]) -> Vec<u8> {
    let output = Run::new("git")
        .args(arguments)
        .current_dir(at)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_PROTOCOL", "version=2")
        .env("HOME", at)
        .env("XDG_CONFIG_HOME", at)
        .env("GIT_AUTHOR_NAME", "The Faces")
        .env("GIT_AUTHOR_EMAIL", "faces")
        .env("GIT_COMMITTER_NAME", "The Faces")
        .env("GIT_COMMITTER_EMAIL", "faces")
        .env("GIT_AUTHOR_DATE", "1798761600 +0000")
        .env("GIT_COMMITTER_DATE", "1798761600 +0000")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .stdin(input)
        .output()
        .unwrap_or_else(|unrun| panic!("git answers: {unrun:?}"));
    assert!(
        output.status.success(),
        "git {arguments:?} ends well: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// What `git` names `what` in `at`.
fn named(at: &Path, what: &str) -> ObjectName {
    let said = git(at, &["rev-parse", what], b"");
    ObjectName::read(String::from_utf8_lossy(&said).trim()).expect("a name")
}

/// The files of the repository: each its path, its mode and its bytes --
/// directories nested, a file that may be run, a link, a file large enough
/// that its pack spans many of a side band's packets, and names that
/// order apart only by a directory's `/`.
fn files() -> Vec<(&'static str, Mode, Vec<u8>)> {
    let large: Vec<u8> = (0_u32..300_000)
        .map(|at| at.wrapping_mul(2_654_435_761).to_be_bytes()[0])
        .collect();
    vec![
        ("2D/fonts/Faces.ttf", Mode::File, large),
        (
            "2D/fonts/README",
            Mode::File,
            b"The faces, drawn.\n".to_vec(),
        ),
        ("2D/run", Mode::Executable, b"#!/bin/sh\nexit 0\n".to_vec()),
        ("a-b", Mode::File, b"a file\n".to_vec()),
        ("a/link", Mode::Link, b"../a-b".to_vec()),
        ("README", Mode::File, Vec::new()),
    ]
}

/// A repository made in a directory of the test's own named `name`, its
/// files [`files`] committed once and tagged [`TAG`], letting any object be
/// asked by its name and filtered as GitHub lets them.
fn repository(name: &str) -> PathBuf {
    let at = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("git-object-{name}-{}", std::process::id()));
    if at.exists() {
        std::fs::remove_dir_all(&at).expect("an old repository removed");
    }
    std::fs::create_dir_all(&at).expect("a directory");
    atomos_testkit::repository::made(&at, &["--initial-branch=main"]);
    for (name, value) in [
        ("uploadpack.allowFilter", "true"),
        ("uploadpack.allowAnySHA1InWant", "true"),
        ("core.symlinks", "true"),
    ] {
        git(&at, &["config", name, value], b"");
    }
    for (path, mode, bytes) in files() {
        let file = at.join(path);
        std::fs::create_dir_all(file.parent().expect("a directory")).expect("its directory");
        match mode {
            Mode::Link => {
                std::os::unix::fs::symlink(String::from_utf8_lossy(&bytes).as_ref(), &file)
                    .expect("a link");
            }
            // Written by a process of its own, which no fork of this one
            // holds open for writing (§5d rule 36).
            Mode::Executable => atomos_testkit::executable::write(&file, &bytes, 0o755),
            _ => std::fs::write(&file, &bytes).expect("a file"),
        }
    }
    git(&at, &["add", "--all"], b"");
    git(&at, &["commit", "--quiet", "--message", "The faces"], b"");
    git(&at, &["tag", TAG], b"");
    at
}

/// The answer `git upload-pack` gives `request` in `at`, as one request of
/// smart HTTP.
fn answered(at: &Path, request: &[u8]) -> Vec<u8> {
    git(at, &["upload-pack", "--stateless-rpc", "."], request)
}

/// The object `name` of `at`, asked by `fetch` as the build asks it --
/// `commit` deepened to itself -- and read out of Git's answer: what it was
/// read as, and its bytes.
fn fetched(
    at: &Path,
    capabilities: &advertisement::Capabilities,
    (name, commit): (&ObjectName, bool),
) -> (pack::Unpacked, Vec<u8>) {
    let asked = request::fetch(capabilities, name, commit);
    let answer = answered(at, &asked);
    let mut section =
        answer::packfile(answer.as_slice()).unwrap_or_else(|refused| panic!("{name}: {refused:?}"));
    let mut bytes = Vec::new();
    let read = pack::read(&mut section, name, MOST, &mut bytes)
        .unwrap_or_else(|refused| panic!("{name}: {refused:?}"));
    section
        .ended()
        .unwrap_or_else(|refused| panic!("{name}: {refused:?}"));
    (read, bytes)
}

/// Verifies: REQ-BUILD-797, REQ-BUILD-796. Technique: differential. Oracle: reference.
///
/// Git's own `upload-pack`, asked as the build asks GitHub: its
/// advertisement read and held to version 2; the tag's reference by
/// `ls-refs`; the commit deepened to itself, each tree on the path to the
/// large file and the file itself, each by its name with `filter tree:0`,
/// each answered with a pack of the one object, read and held to what
/// `git cat-file` says it is; the path walked through what was read; and
/// the tree the crate writes of the files is the tree Git committed.
#[test]
#[ignore = "an oracle: needs git, and the mechanism stage runs it"]
fn git_s_upload_pack_answers_every_object_of_a_walk_as_the_readers_read_it() {
    let at = repository("walk");
    let mut advertised = SERVICE.to_vec();
    advertised.extend(git(
        &at,
        &["upload-pack", "--stateless-rpc", "--advertise-refs", "."],
        b"",
    ));
    let capabilities = advertisement::read(advertised.as_slice())
        .unwrap_or_else(|refused| panic!("the advertisement: {refused:?}"));
    let commit = named(&at, "HEAD");
    let references = answer::references(
        answered(
            &at,
            &request::references(&capabilities, TAG).expect("a request"),
        )
        .as_slice(),
    )
    .unwrap_or_else(|refused| panic!("ls-refs: {refused:?}"));
    assert_eq!(
        references,
        vec![answer::Reference {
            name: format!("refs/tags/{TAG}"),
            object: commit,
            peeled: None,
        }],
        "the tag's reference"
    );
    let (read, content) = fetched(&at, &capabilities, (&commit, true));
    assert_eq!(read.kind, Kind::Commit);
    assert_eq!(
        content,
        git(&at, &["cat-file", "commit", &commit.to_string()], b"")
    );
    let mut tree = object::tree_of(&content).expect("a commit");
    assert_eq!(tree, named(&at, "HEAD^{tree}"));
    for (step, name) in ["2D", "fonts", "Faces.ttf"].into_iter().enumerate() {
        let (read, content) = fetched(&at, &capabilities, (&tree, false));
        assert_eq!(read.kind, Kind::Tree);
        assert_eq!(
            content,
            git(&at, &["cat-file", "tree", &tree.to_string()], b"")
        );
        let (mode, next) = object::entry(&content, name.as_bytes())
            .expect("a tree")
            .expect("its entry");
        assert_eq!(mode, if step < 2 { Mode::Tree } else { Mode::File });
        tree = next;
    }
    let (read, content) = fetched(&at, &capabilities, (&tree, false));
    assert_eq!(read.kind, Kind::Blob);
    assert_eq!(tree, named(&at, "HEAD:2D/fonts/Faces.ttf"));
    assert_eq!(content, files()[0].2);
    // The crate's writer: the files' tree as Git committed it.
    let blobs: Vec<(&'static str, Mode, ObjectName)> = files()
        .into_iter()
        .map(|(path, mode, bytes)| (path, mode, object::named(Kind::Blob, &bytes)))
        .collect();
    assert_eq!(
        object::tree(
            blobs
                .iter()
                .map(|(path, mode, blob)| (path.as_bytes(), *mode, *blob))
        ),
        named(&at, "HEAD^{tree}"),
        "the tree Git committed"
    );
}

/// Verifies: REQ-BUILD-797. Technique: differential. Oracle: reference.
///
/// Git's own `pack-objects`, asked for a pack of each object of the
/// repository alone -- every blob, tree and the commit --: each read by
/// the crate as the one object it is, its bytes what `git cat-file` says.
#[test]
#[ignore = "an oracle: needs git, and the mechanism stage runs it"]
fn git_s_pack_of_any_one_object_is_read_as_git_reads_it() {
    let at = repository("packs");
    let listed = git(&at, &["rev-list", "--objects", "--all"], b"");
    let names: Vec<ObjectName> = String::from_utf8_lossy(&listed)
        .lines()
        .filter_map(|line| line.split(' ').next())
        .map(|name| ObjectName::read(name).expect("a name"))
        .collect();
    assert_eq!(names.len(), 11, "a commit, four trees and six blobs");
    for name in names {
        let written = name.to_string();
        let pack = git(
            &at,
            &["pack-objects", "--stdout", "--no-reuse-delta", "--quiet"],
            format!("{written}\n").as_bytes(),
        );
        let mut bytes = Vec::new();
        let read = pack::read(pack.as_slice(), &name, MOST, &mut bytes)
            .unwrap_or_else(|refused| panic!("{written}: {refused:?}"));
        let kind = String::from_utf8_lossy(&git(&at, &["cat-file", "-t", &written], b""))
            .trim()
            .to_owned();
        assert_eq!(read.kind.word(), kind, "{written}");
        assert_eq!(
            bytes,
            git(&at, &["cat-file", &kind, &written], b""),
            "{written}"
        );
    }
}
