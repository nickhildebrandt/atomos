// SPDX-License-Identifier: Apache-2.0

//! The snapshot (decision 0375; research `project-store.md` §6.2): a
//! version holds exactly what the build reads, each thing as the build's
//! reader of sources finds it.

mod common;

use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use atomos_project_store::object::{Kind, Objects};
use atomos_project_store::snapshot::{Error, MOST_LINKS, Reading, Selection};
use atomos_project_store::tree::{self, Entry, LONGEST, Mode, Tree};
use atomos_statement::Digest;

use common::{Thing, directory, everything, lay, version, withheld};

/// The tree named `name`, read from `replica`.
fn tree_of(replica: &Path, name: &Digest) -> Tree {
    let objects = Objects::read_only(replica).expect("the objects");
    tree::read(&objects.read(Kind::Tree, name).expect("the tree")).expect("it reads")
}

/// The tree's entry at `path`, a name at a time from `root`.
fn entry_at(replica: &Path, root: &Digest, path: &str) -> Entry {
    let mut tree = tree_of(replica, root);
    let names: Vec<&str> = path.split('/').collect();
    for (index, name) in names.iter().enumerate() {
        let entry = *tree
            .get(name)
            .unwrap_or_else(|| panic!("{path}: no {name}"));
        if index + 1 == names.len() {
            return entry;
        }
        tree = tree_of(replica, &entry.digest);
    }
    unreachable!("a path has a last name, which returns")
}

#[test]
fn a_version_holds_each_thing_as_its_mode_and_its_bytes() {
    // Technique: equivalence partitioning over the four modes -- a plain
    // file, an executable one, an empty directory, a link inside the
    // project; oracle: research project-store.md §6.2's entries, the
    // owner's executable bit as Git reads it (`atomos_modulekit::sources`).
    let (project, replica) = (directory(), directory());
    lay(
        project.path(),
        &[
            ("motd", Thing::File(b"hello\n".to_vec(), false)),
            ("bin/install", Thing::File(b"#!".to_vec(), true)),
            ("empty", Thing::Directory),
            ("issue", Thing::Link("motd".to_owned())),
        ],
    );
    let root = version(project.path(), replica.path(), &everything());
    let entry = |path| entry_at(replica.path(), &root, path);
    assert_eq!(
        entry("motd"),
        Entry {
            mode: Mode::File,
            digest: Kind::Blob.name(b"hello\n")
        }
    );
    assert_eq!(entry("bin/install").mode, Mode::Executable);
    assert_eq!(
        entry("empty"),
        Entry {
            mode: Mode::Directory,
            digest: Tree::new().name()
        }
    );
    assert_eq!(
        entry("issue"),
        Entry {
            mode: Mode::Link,
            digest: Kind::Blob.name(b"motd")
        }
    );
    let top: Vec<String> = tree_of(replica.path(), &root)
        .entries()
        .map(|(name, _)| name.to_string())
        .collect();
    assert_eq!(top, ["bin", "empty", "issue", "motd"]);
}

#[test]
fn only_what_the_build_reads_is_held_and_the_rest_is_said() {
    // Technique: partition -- an input of each reading, a file nothing
    // reads, a person's own Git, the withheld places, an input outside, a
    // file a program writes at the top of the project and knows of;
    // oracle: research project-store.md §6.2 -- a version holds exactly
    // what the build reads, and `validate` lists what nothing references.
    let (project, replica) = (directory(), directory());
    lay(
        project.path(),
        &[
            (
                "atomos.project.yaml",
                Thing::File(b"name: p\n".to_vec(), false),
            ),
            (
                "gw.atomos.yaml",
                Thing::File(b"hostname: gw\n".to_vec(), false),
            ),
            ("files/motd", Thing::File(b"hi".to_vec(), false)),
            ("site/index.html", Thing::File(b"<p>".to_vec(), false)),
            ("site/.hidden", Thing::File(b"no".to_vec(), false)),
            ("notes.txt", Thing::File(b"mine".to_vec(), false)),
            ("AGENTS.md", Thing::File(b"# agents".to_vec(), false)),
            ("files/AGENTS.md", Thing::File(b"# agents".to_vec(), false)),
            ("site/.git/HEAD", Thing::File(b"ref".to_vec(), false)),
            (".git/config", Thing::File(b"[core]".to_vec(), false)),
            (
                "atomos.project.vault",
                Thing::File(b"sealed".to_vec(), false),
            ),
            (
                "atomos.project.keys/ca.key",
                Thing::File(b"secret".to_vec(), false),
            ),
        ],
    );
    let mut selection = Selection::new(withheld());
    selection.add("", "atomos.project.yaml", Reading::Followed);
    selection.add("", "./gw.atomos.yaml", Reading::Followed);
    selection.add("", "files/motd", Reading::Itself);
    selection.add("files", "../site", Reading::Tree { dot_files: false });
    let survey = selection.survey(project.path()).expect("surveyed");
    assert_eq!(
        survey.held().collect::<Vec<_>>(),
        [
            "atomos.project.yaml",
            "files/motd",
            "gw.atomos.yaml",
            "site",
            "site/index.html"
        ]
    );
    // An input outside the project is refused, never noted: a
    // configuration names files of the project alone (REQ-RESOURCE-84).
    for (directory, from, named) in [
        ("", "/etc/motd", "/etc/motd"),
        ("files", "../../elsewhere", "files/../../elsewhere"),
    ] {
        let mut outside = selection.clone();
        outside.add(directory, from, Reading::Itself);
        let error = outside.survey(project.path()).expect_err("outside");
        assert!(
            matches!(&error, Error::Outside { path } if path == named),
            "{}",
            atomos_error::said(&error)
        );
    }
    assert_eq!(
        survey
            .unreferenced(project.path(), &["AGENTS.md"])
            .expect("listed"),
        ["files/AGENTS.md", "notes.txt", "site/.hidden"],
        "a file known at the top of the project is passed over, there alone"
    );
    let objects = Objects::open(replica.path()).expect("the objects");
    let root = survey.write(&objects).expect("written");
    let top: Vec<String> = tree_of(replica.path(), &root)
        .entries()
        .map(|(name, _)| name.to_string())
        .collect();
    assert_eq!(
        top,
        ["atomos.project.yaml", "files", "gw.atomos.yaml", "site"]
    );
}

#[test]
fn an_input_in_a_withheld_place_is_refused_by_its_path() {
    // Technique: partition -- a withheld place named, and walked over as
    // part of a tree; oracle: research project-store.md §6.1 -- the
    // replica, the vault and the keys never enter a version.
    let project = directory();
    lay(
        project.path(),
        &[
            (
                "atomos.project.keys/ca.key",
                Thing::File(b"secret".to_vec(), false),
            ),
            ("motd", Thing::File(b"hi".to_vec(), false)),
        ],
    );
    let mut named = Selection::new(withheld());
    named.add("", "atomos.project.keys/ca.key", Reading::Itself);
    let error = named.survey(project.path()).expect_err("withheld");
    assert!(
        matches!(&error, Error::Withheld { path, place } if path == "atomos.project.keys/ca.key" && place == "atomos.project.keys"),
        "{}",
        atomos_error::said(&error)
    );
    let error = everything().survey(project.path()).expect_err("withheld");
    assert!(
        matches!(&error, Error::Withheld { place, .. } if place == "atomos.project.keys"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(atomos_error::said(&error).contains("no version holds"));
}

#[test]
fn an_input_in_a_git_repository_is_refused_and_one_skipped_is_not_listed() {
    // Technique: partition -- a Git repository's file named, walked over
    // in a tree that reads dot files, and lying beside the inputs in one
    // that does not, with the files Git reads from a working tree; oracle:
    // Q-491 and decision 0375 -- atomos reads no Git repository, so no
    // version holds one and no checkout writes into one, and a person's own
    // repository and its files -- the `.gitignore` `atomos init` writes --
    // are no files nothing reads.
    let project = directory();
    lay(
        project.path(),
        &[
            (".git/config", Thing::File(b"[core]".to_vec(), false)),
            ("site/index.html", Thing::File(b"<p>".to_vec(), false)),
            ("site/.git/HEAD", Thing::File(b"ref".to_vec(), false)),
            (".gitignore", Thing::File(b"/keys/".to_vec(), false)),
            (".gitmodules", Thing::File(b"[sub]".to_vec(), false)),
            ("site/.gitattributes", Thing::File(b"*".to_vec(), false)),
        ],
    );
    let mut named = Selection::new(withheld());
    named.add("", ".git/config", Reading::Itself);
    let error = named
        .survey(project.path())
        .expect_err("in a Git repository");
    assert!(
        matches!(&error, Error::Git { path } if path == ".git/config"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(atomos_error::said(&error).contains("never reads one"));
    let mut walked = Selection::new(withheld());
    walked.add("", "site", Reading::Tree { dot_files: true });
    assert!(matches!(
        walked.survey(project.path()),
        Err(Error::Git { path }) if path == "site/.git"
    ));
    let mut skipped = Selection::new(withheld());
    skipped.add("", "site", Reading::Tree { dot_files: false });
    let survey = skipped.survey(project.path()).expect("surveyed");
    assert_eq!(
        survey.held().collect::<Vec<_>>(),
        ["site", "site/index.html"]
    );
    assert_eq!(
        survey.unreferenced(project.path(), &[]).expect("listed"),
        Vec::<String>::new()
    );
}

#[test]
fn a_link_inside_the_project_is_held_and_one_leading_out_is_refused() {
    // Technique: partition over a link's target -- beside, above within,
    // absolute, climbing out -- and over its place, copied as itself or
    // walked in a tree; oracle: research project-store.md §6.2, "a link
    // inside the project".
    let project = directory();
    lay(
        project.path(),
        &[
            ("etc/motd", Thing::File(b"hi".to_vec(), false)),
            ("etc/issue", Thing::Link("../etc/motd".to_owned())),
            ("out/absolute", Thing::Link("/etc/passwd".to_owned())),
            ("out/climbing", Thing::Link("../../passwd".to_owned())),
        ],
    );
    let mut inside = Selection::new(withheld());
    inside.add("", "etc", Reading::Tree { dot_files: false });
    assert!(inside.survey(project.path()).is_ok());
    let mut copied = Selection::new(withheld());
    copied.add("", "etc/issue", Reading::Itself);
    assert_eq!(
        copied
            .survey(project.path())
            .expect("surveyed")
            .held()
            .collect::<Vec<_>>(),
        ["etc/issue", "etc/motd"],
        "a link copied as itself is held, and what it leads to, which the build looks at"
    );
    for (from, target) in [
        ("out/absolute", "/etc/passwd"),
        ("out/climbing", "../../passwd"),
    ] {
        let mut itself = Selection::new(withheld());
        itself.add("", from, Reading::Itself);
        let error = itself.survey(project.path()).expect_err(from);
        assert!(
            matches!(&error, Error::LeadsOut { path, target: found } if path == from && found == target),
            "{}",
            atomos_error::said(&error)
        );
    }
    let mut walked = Selection::new(withheld());
    walked.add("", "out", Reading::Tree { dot_files: false });
    assert!(matches!(
        walked.survey(project.path()),
        Err(Error::LeadsOut { .. })
    ));
}

#[test]
fn a_chain_of_links_each_inside_by_its_words_that_leads_out_is_refused() {
    // Technique: partition over the review's chain -- `p/q/b -> ../../z`
    // and `p/q/a -> b/../../..`, each inside by its words -- walked in a
    // tree and copied as itself, beside the same chain that stays inside;
    // oracle: path_resolution(7), followed as the kernel follows it
    // (`atomos_config::links`, the check step's rule too).
    let project = directory();
    lay(
        project.path(),
        &[
            ("z/f", Thing::File(b"f".to_vec(), false)),
            ("p/q/b", Thing::Link("../../z".to_owned())),
            ("p/q/c", Thing::Link("b/..".to_owned())),
        ],
    );
    let mut walked = Selection::new(withheld());
    walked.add("", "p", Reading::Tree { dot_files: false });
    assert!(walked.survey(project.path()).is_ok(), "b/.. is the project");
    lay(
        project.path(),
        &[("p/q/a", Thing::Link("b/../../..".to_owned()))],
    );
    let error = walked.survey(project.path()).expect_err("walked out");
    assert!(
        matches!(&error, Error::LeadsOut { path, target } if path == "p/q/a" && target == "b/../../.."),
        "{}",
        atomos_error::said(&error)
    );
    let mut itself = Selection::new(withheld());
    itself.add("p/q", "a", Reading::Itself);
    assert!(matches!(
        itself.survey(project.path()),
        Err(Error::LeadsOut { path, .. }) if path == "p/q/a"
    ));
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn where_a_link_leads_that_cannot_be_read_is_said_by_its_path() {
    // Technique: fault injection -- a link copied in a tree whose target
    // lies below a directory nobody may enter; oracle: §6, a refusal names
    // its place and its cause.
    let project = directory();
    lay(
        project.path(),
        &[
            ("site/pointer", Thing::Link("../locked/inner".to_owned())),
            ("locked/inner", Thing::File(b"x".to_vec(), false)),
        ],
    );
    let locked = project.path().join("locked");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).expect("closed");
    let mut walked = Selection::new(withheld());
    walked.add("", "site", Reading::Tree { dot_files: false });
    let refused = walked.survey(project.path());
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).expect("opened");
    let error = refused.expect_err("unreadable");
    assert!(
        matches!(&error, Error::Resolving { path, .. } if path == "site/pointer"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(atomos_error::said(&error).contains("where the link site/pointer leads"));
}

#[test]
fn an_absolute_source_below_the_project_s_directory_is_the_project_s() {
    // Technique: boundary -- an absolute source just below the project's
    // directory, named from the project's directory and from a machine's,
    // one beside it that shares its name's beginning, and one climbing out
    // from below; oracle: the review's finding 6 -- a path is read by its
    // names, so one below the project's directory is one of the project's,
    // and it is never refused as outside, while one beside it or climbing
    // out is (REQ-RESOURCE-84).
    let project = directory();
    lay(
        project.path(),
        &[
            ("files/motd", Thing::File(b"hi".to_vec(), false)),
            ("machines/issue", Thing::File(b"x".to_vec(), false)),
        ],
    );
    let root = project.path().display().to_string();
    let mut selection = Selection::new(withheld());
    selection.add("", &format!("{root}/files/motd"), Reading::Itself);
    selection.add(&format!("{root}/machines"), "issue", Reading::Itself);
    let survey = selection.survey(project.path()).expect("surveyed");
    assert_eq!(
        survey.held().collect::<Vec<_>>(),
        ["files/motd", "machines/issue"]
    );
    for (from, named) in [
        (format!("{root}-beside/motd"), format!("{root}-beside/motd")),
        (
            format!("{root}/files/../../away"),
            "files/../../away".to_owned(),
        ),
    ] {
        let mut outside = selection.clone();
        outside.add("", &from, Reading::Itself);
        let error = outside.survey(project.path()).expect_err("outside");
        assert!(
            matches!(&error, Error::Outside { path } if *path == named),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_link_on_the_way_is_held_and_followed_where_it_leads() {
    // Technique: state transition through links -- an intermediate link,
    // a file read through a link, a tree's root named through one, a `..`
    // after a link, a link out of the project on the way, a loop; oracle:
    // path_resolution(7) -- a `..` climbs from where the links before it
    // led, not from the path as written -- and its ELOOP bound.
    let project = directory();
    lay(
        project.path(),
        &[
            ("common/motd", Thing::File(b"hi".to_vec(), false)),
            ("shared", Thing::Link("common".to_owned())),
            ("version", Thing::Link("common/motd".to_owned())),
            ("away", Thing::Link("/etc".to_owned())),
            ("loop", Thing::Link("loop".to_owned())),
            ("a/b", Thing::Directory),
            ("a/x", Thing::File(b"below a".to_vec(), false)),
            ("x", Thing::File(b"at the top".to_vec(), false)),
            ("deep", Thing::Link("a/b".to_owned())),
        ],
    );
    let mut selection = Selection::new(withheld());
    selection.add("", "shared/motd", Reading::Itself);
    selection.add("", "version", Reading::Followed);
    selection.add("", "shared", Reading::Tree { dot_files: false });
    selection.add("", "deep/../x", Reading::Itself);
    let survey = selection.survey(project.path()).expect("surveyed");
    assert_eq!(
        survey.held().collect::<Vec<_>>(),
        ["a/x", "common", "common/motd", "deep", "shared", "version"],
        "deep/../x is a/x, which the build reads, and x is not"
    );
    let mut above = Selection::new(withheld());
    above.add("", "deep/..", Reading::Tree { dot_files: false });
    assert_eq!(
        above
            .survey(project.path())
            .expect("surveyed")
            .held()
            .collect::<Vec<_>>(),
        ["a", "a/b", "a/x", "deep"]
    );
    let mut away = selection.clone();
    away.add("", "away/hostname", Reading::Itself);
    let error = away.survey(project.path()).expect_err("led out");
    assert!(
        matches!(&error, Error::Outside { path } if path == "away/hostname"),
        "{}",
        atomos_error::said(&error)
    );
    let mut looping = Selection::new(withheld());
    looping.add("", "loop", Reading::Followed);
    let error = looping.survey(project.path()).expect_err("a loop");
    assert!(
        matches!(&error, Error::Links { path } if path == "loop"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(atomos_error::said(&error).contains(&MOST_LINKS.to_string()));
}

#[test]
fn a_thing_where_the_build_reads_another_kind_is_refused() {
    // Technique: partition over what the build reads and what is there --
    // a directory where one file is read, a file where a tree is, a file
    // on the way to a path, a path that is not there; oracle: the build's
    // own reader, which reads each so or not at all.
    let project = directory();
    lay(
        project.path(),
        &[
            ("etc/motd", Thing::File(b"hi".to_vec(), false)),
            ("top", Thing::File(b"x".to_vec(), false)),
        ],
    );
    let refused = |from: &str, reading| {
        let mut selection = Selection::new(withheld());
        selection.add("", from, reading);
        selection.survey(project.path()).expect_err(from)
    };
    assert!(matches!(refused("etc", Reading::Itself), Error::Directory { path } if path == "etc"));
    assert!(matches!(refused(".", Reading::Followed), Error::Directory { path } if path == "."));
    assert!(matches!(
        refused("top", Reading::Tree { dot_files: false }),
        Error::File { path } if path == "top"
    ));
    assert!(matches!(refused("top/motd", Reading::Itself), Error::File { path } if path == "top"));
    let missing = refused("absent", Reading::Itself);
    assert!(matches!(missing, Error::Source { .. }));
    assert!(atomos_error::said(&missing).contains("absent"));
}

#[test]
fn names_a_tree_cannot_hold_are_refused_and_one_at_the_limit_is_held() {
    // Technique: boundary -- a name of 255 bytes, the most a Linux file
    // system holds -- and partition over names no tree holds: a control
    // character, bytes that are not UTF-8; oracle: decision 0375's names
    // and the build's reader, which refuses a name that is not UTF-8.
    let (project, replica) = (directory(), directory());
    let longest = "n".repeat(LONGEST);
    lay(
        project.path(),
        &[(longest.as_str(), Thing::File(b"x".to_vec(), false))],
    );
    let root = version(project.path(), replica.path(), &everything());
    assert_eq!(entry_at(replica.path(), &root, &longest).mode, Mode::File);

    let control = directory();
    lay(
        control.path(),
        &[("a\u{1}b", Thing::File(b"x".to_vec(), false))],
    );
    let error = everything()
        .survey(control.path())
        .expect("the build reads it")
        .write(&Objects::open(replica.path()).expect("the objects"))
        .expect_err("no tree holds it");
    assert!(
        matches!(&error, Error::Name { path, .. } if path == "a\u{1}b"),
        "{}",
        atomos_error::said(&error)
    );

    let foreign = directory();
    std::fs::write(
        foreign.path().join(std::ffi::OsStr::from_bytes(b"caf\xe9")),
        b"x",
    )
    .expect("a name in Latin-1");
    assert!(matches!(
        everything().survey(foreign.path()),
        Err(Error::Source { .. })
    ));
}

#[test]
fn the_order_files_were_written_in_changes_no_name() {
    // Technique: metamorphic -- the same files laid in two orders, which a
    // file system may list in two orders too (§5d rule 41); oracle: a
    // version's name is a function of its contents alone.
    let things = [
        ("b/two", Thing::File(b"2".to_vec(), false)),
        ("a", Thing::File(b"1".to_vec(), true)),
        ("b/one", Thing::Link("two".to_owned())),
        ("c/d/e", Thing::Directory),
    ];
    let reversed: Vec<_> = things.iter().rev().cloned().collect();
    let (first, second, replica) = (directory(), directory(), directory());
    lay(first.path(), &things);
    lay(second.path(), &reversed);
    assert_eq!(
        version(first.path(), replica.path(), &everything()),
        version(second.path(), replica.path(), &everything())
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_mode_changed_changes_its_entry_and_the_trees_above_it_alone() {
    // Technique: metamorphic -- one file made executable; oracle: a
    // Merkle tree -- exactly its entry and every tree above it change, and
    // nothing beside them.
    let (project, replica) = (directory(), directory());
    lay(
        project.path(),
        &[
            ("etc/app/run", Thing::File(b"go".to_vec(), false)),
            ("etc/app/conf", Thing::File(b"c".to_vec(), false)),
            ("etc/other/x", Thing::File(b"x".to_vec(), false)),
            ("top", Thing::File(b"t".to_vec(), false)),
        ],
    );
    let before = version(project.path(), replica.path(), &everything());
    std::fs::set_permissions(
        project.path().join("etc/app/run"),
        std::fs::Permissions::from_mode(0o755),
    )
    .expect("made executable");
    let after = version(project.path(), replica.path(), &everything());
    assert_ne!(before, after);
    let at = |root: &Digest, path| entry_at(replica.path(), root, path);
    assert_eq!(at(&before, "etc/app/run").mode, Mode::File);
    assert_eq!(at(&after, "etc/app/run").mode, Mode::Executable);
    assert_eq!(
        at(&before, "etc/app/run").digest,
        at(&after, "etc/app/run").digest
    );
    for changed in ["etc", "etc/app"] {
        assert_ne!(at(&before, changed), at(&after, changed), "{changed}");
    }
    for unchanged in ["etc/app/conf", "etc/other", "top"] {
        assert_eq!(at(&before, unchanged), at(&after, unchanged), "{unchanged}");
    }
}

#[test]
fn a_directory_that_cannot_be_listed_is_said_by_its_path() {
    // Technique: fault injection -- the project's directory gone between
    // the survey and the listing; oracle: §6, the place and the system's
    // own cause.
    let project = directory();
    lay(
        project.path(),
        &[("motd", Thing::File(b"hi".to_vec(), false))],
    );
    let survey = everything().survey(project.path()).expect("surveyed");
    let gone = project.path().join("gone");
    let error = survey.unreferenced(&gone, &[]).expect_err("not there");
    assert!(
        matches!(&error, Error::Listing { path, .. } if *path == gone.display().to_string()),
        "{}",
        atomos_error::said(&error)
    );
}
