// SPDX-License-Identifier: Apache-2.0

//! The image a module writes through.
//!
//! The claim is not that a module would not write outside the image. It is
//! that the type it is handed has no way to express it, which is the same
//! argument §11b makes about the configuration, one level down.
//!
//! The tree is data rather than a directory, so what these tests read back is
//! what the packer would be handed — including the ownership a build running
//! unprivileged could not put on a real file.

use std::collections::{BTreeMap, BTreeSet};

use atomos_composition::realise::Patch;
use atomos_modulekit::rootfs::{
    Content, Entry, Error, KernelGrant, Owner, Reserved, Rootfs, UnitGrant, Unrecorded,
};
use atomos_objects::KernelDirectory;

/// The entry at a path, or a panic naming it.
fn at<'a>(rootfs: &'a Rootfs, path: &str) -> &'a Entry {
    rootfs
        .entry(path)
        .unwrap_or_else(|| panic!("{path} is not in the image"))
}

// --- what a module writes ----------------------------------------------

#[test]
fn a_file_lands_inside_the_image_with_its_directories_made() {
    let mut rootfs = Rootfs::new();
    rootfs
        .write("/etc/thing/conf.d/thing.conf", b"[Thing]\n", 0o644)
        .expect("a writable tree");

    assert_eq!(
        rootfs.read("/etc/thing/conf.d/thing.conf").expect("read"),
        b"[Thing]\n"
    );
    assert!(rootfs.exists("/etc/thing/conf.d/thing.conf"));
    assert!(!rootfs.exists("/etc/nothing"));

    // The directories above it are there as well, and are directories: a
    // packer handed a file whose parent is missing cannot write it.
    for implied in ["/etc", "/etc/thing", "/etc/thing/conf.d"] {
        assert_eq!(
            at(&rootfs, implied).content,
            Content::Directory,
            "{implied}"
        );
        assert_eq!(at(&rootfs, implied).mode, 0o755, "{implied}");
    }
}

#[test]
fn a_file_carries_the_mode_it_was_written_with() {
    let mut rootfs = Rootfs::new();
    rootfs
        .write("/etc/shadow-ish", b"secret\n", 0o600)
        .expect("a writable tree");
    assert_eq!(at(&rootfs, "/etc/shadow-ish").mode, 0o600);
}

#[test]
fn ownership_is_something_the_tree_carries_rather_than_something_it_applies() {
    // The whole reason the tree is data: a build runs unprivileged and could
    // not give a file to root on a real filesystem. It can say that the file
    // is root's, and the packer writes that into the image.
    let mut rootfs = Rootfs::new();
    rootfs
        .write("/etc/hostname", b"gw\n", 0o644)
        .expect("write");
    rootfs
        .put(
            "/home/ada/.ssh/authorized_keys",
            Entry::file("ssh-ed25519 AAAA\n", 0o600).owned_by(Owner::user(1000, 1000)),
        )
        .expect("write");

    assert_eq!(at(&rootfs, "/etc/hostname").owner, Owner::ROOT);
    assert_eq!(
        at(&rootfs, "/home/ada/.ssh/authorized_keys").owner,
        Owner::user(1000, 1000)
    );
}

#[test]
fn an_extended_attribute_survives_into_the_tree() {
    // Debian's packages ship capabilities on binaries. An image that dropped them
    // would fail at runtime in a way nothing in the build could explain.
    let mut rootfs = Rootfs::new();
    rootfs
        .put(
            "/usr/bin/ping",
            Entry::file("ELF", 0o755).with_xattr("security.capability", [1, 2, 3]),
        )
        .expect("write");

    assert_eq!(
        at(&rootfs, "/usr/bin/ping").xattrs["security.capability"],
        vec![1, 2, 3]
    );
}

#[test]
fn writing_again_replaces_rather_than_grows() {
    // A second build over the same tree writes the file. Appending would make
    // a build depend on how many times it had run.
    let mut rootfs = Rootfs::new();
    rootfs.write("/etc/motd", b"first\n", 0o644).expect("write");
    rootfs
        .write("/etc/motd", b"second\n", 0o600)
        .expect("write");

    assert_eq!(rootfs.read("/etc/motd").expect("read"), b"second\n");
    assert_eq!(at(&rootfs, "/etc/motd").mode, 0o600, "and the mode with it");
    assert_eq!(rootfs.len(), 2, "one file and the directory above it");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_directory_that_is_already_there_keeps_what_it_is() {
    // base-files' /etc has a mode and an owner, and a module writing into
    // it is not a module redecorating it.
    let mut rootfs = Rootfs::seeded(
        [(
            "etc".to_owned(),
            Entry::directory(0o700).owned_by(Owner::user(1, 1)),
        )]
        .into(),
    )
    .expect("a tree the image can hold");
    rootfs.directory("/etc", 0o755, Owner::ROOT).expect("again");

    assert_eq!(at(&rootfs, "/etc").mode, 0o700);
    assert_eq!(at(&rootfs, "/etc").owner, Owner::user(1, 1));
}

#[test]
fn a_link_keeps_its_target_exactly_as_written() {
    // The target is not resolved: a link is resolved inside the finished
    // image, where paths mean something different from here.
    let mut rootfs = Rootfs::new();
    rootfs
        .link("/etc/thing/enabled/thing.conf", "../thing.conf")
        .expect("a writable tree");

    assert_eq!(
        at(&rootfs, "/etc/thing/enabled/thing.conf").content,
        Content::Symlink("../thing.conf".to_owned())
    );
}

#[test]
fn linking_again_replaces_the_link_rather_than_refusing_it() {
    // A second build over the same tree would otherwise be refused for its own
    // output: the link is a symbolic link, and a strict check of the last
    // component would say so.
    let mut rootfs = Rootfs::new();
    rootfs.link("/etc/thing", "../first").expect("first");
    rootfs.link("/etc/thing", "../second").expect("second");

    assert_eq!(
        at(&rootfs, "/etc/thing").content,
        Content::Symlink("../second".to_owned())
    );
}

#[test]
fn a_link_at_the_top_of_the_image_has_the_root_as_its_parent() {
    let mut rootfs = Rootfs::new();
    rootfs.link("/bin", "usr/bin").expect("a writable tree");
    assert_eq!(
        at(&rootfs, "/bin").content,
        Content::Symlink("usr/bin".to_owned())
    );
}

#[test]
fn what_was_taken_out_is_gone_with_everything_under_it() {
    // A directory removed halfway is a tree nothing can reach -- the same rule
    // the layer reader applies to a whiteout.
    let mut rootfs = Rootfs::new();
    rootfs
        .write("/var/lib/apt/lists/x", b"a", 0o644)
        .expect("a");
    rootfs
        .write("/var/lib/apt/lists/y", b"b", 0o644)
        .expect("b");
    rootfs
        .write("/var/lib/dpkg/status", b"c", 0o644)
        .expect("c");

    assert_eq!(
        rootfs.remove("/var/lib/apt").expect("removable"),
        4,
        "the directory, the one below it, and the two files"
    );
    assert!(!rootfs.exists("/var/lib/apt/lists/x"));
    assert!(!rootfs.exists("/var/lib/apt/lists"));
    assert!(
        rootfs.exists("/var/lib/dpkg/status"),
        "a prefix match on the name would have taken this too"
    );
    assert_eq!(
        rootfs.remove("/var/lib/apt").expect("removable"),
        0,
        "removing what is not there is nothing removed, not a failure"
    );
}

#[test]
fn a_sibling_whose_name_goes_on_does_not_stop_the_removal_half_way() {
    // `doc-base` sorts between `doc` and `doc/`: '-' comes before '/'. A
    // removal that stopped at the first name not under the directory would
    // stop there and leave the directory's contents behind it.
    let mut rootfs = Rootfs::new();
    for path in [
        "/usr/share/doc/pkg/copyright",
        "/usr/share/doc-base/pkg",
        "/usr/share/doc.d/x",
    ] {
        rootfs.write(path, b"x", 0o644).expect("written");
    }

    assert_eq!(rootfs.remove("/usr/share/doc").expect("removable"), 3);
    assert!(!rootfs.exists("/usr/share/doc/pkg/copyright"));
    assert!(rootfs.exists("/usr/share/doc-base/pkg"));
    assert!(rootfs.exists("/usr/share/doc.d/x"));
}

/// A tree of a few entries, none of them a change: what a step is given.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn given(entries: &[(&str, Entry)]) -> Rootfs {
    Rootfs::seeded(
        entries
            .iter()
            .map(|(path, entry)| ((*path).to_owned(), entry.clone()))
            .collect(),
    )
    .expect("a tree the image can hold")
}

/// A record of what programs left, as the sandbox reads one back.
fn left(entries: &[(&str, Entry)]) -> Vec<(String, Entry)> {
    entries
        .iter()
        .map(|(path, entry)| ((*path).to_owned(), entry.clone()))
        .collect()
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn what_programs_did_elsewhere_is_put_in_as_what_it_changed() {
    // For a step whose work happened somewhere else -- in the sandbox, where
    // a program nobody here controls changed the tree. What comes back is
    // what the filesystem it ran on recorded, and what changed is what is
    // different: a file it copied up and left as it was is no change.
    let mut image = given(&[
        ("etc", Entry::directory(0o755)),
        ("etc/hostname", Entry::file("gw\n", 0o644)),
        ("etc/motd", Entry::file("old\n", 0o644)),
        ("etc/issue", Entry::file("same\n", 0o644)),
    ]);
    let record = image.recorded();

    image
        .undergo(
            &["etc/motd".to_owned()],
            left(&[
                ("etc", Entry::directory(0o755)),
                ("etc/hostname", Entry::file("gw01\n", 0o644)),
                ("etc/issue", Entry::file("same\n", 0o644)),
                ("usr", Entry::directory(0o755)),
                ("usr/bin", Entry::directory(0o755)),
                ("usr/bin/vim", Entry::file("ELF", 0o755)),
            ]),
        )
        .expect("a tree");

    assert!(image.by_modules().is_empty(), "nobody's module's");
    assert_eq!(
        record
            .take_changes(&mut image)
            .expect("in its record's custody")
            .into_iter()
            .collect::<Vec<_>>(),
        ["etc/hostname", "etc/motd", "usr", "usr/bin", "usr/bin/vim"],
        "what was written, what was added and what is gone -- and not what stayed"
    );
    assert_eq!(image.read("/etc/hostname").expect("read"), b"gw01\n");
    assert!(!image.exists("/etc/motd"));
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn something_that_is_not_a_directory_has_nothing_under_it() {
    // A file where a directory was: an overlay shows the file, and nothing of
    // what the directory held.
    let mut image = given(&[
        ("srv", Entry::directory(0o755)),
        ("srv/data", Entry::directory(0o755)),
        ("srv/data/deep", Entry::directory(0o755)),
        ("srv/data/deep/file", Entry::file("x", 0o644)),
        ("srv/data-kept", Entry::file("stays", 0o644)),
    ]);
    let record = image.recorded();
    image
        .undergo(&[], left(&[("srv/data", Entry::file("now a file", 0o644))]))
        .expect("a tree");
    assert_eq!(image.read("/srv/data").expect("a file"), b"now a file");
    assert!(!image.exists("/srv/data/deep/file"));
    assert!(
        image.exists("/srv/data-kept"),
        "a neighbour is not under it"
    );

    // And a directory taken away takes what it held.
    record
        .take_changes(&mut image)
        .expect("in its record's custody");
    image
        .undergo(&["srv".to_owned()], Vec::new())
        .expect("a tree");
    assert!(image.is_empty());
    assert_eq!(
        record
            .take_changes(&mut image)
            .expect("in its record's custody")
            .len(),
        3
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn what_is_gone_and_never_was_there_is_no_change() {
    // A whiteout over something this tree never had -- something the
    // programs made and took away again -- takes nothing out.
    let mut image = given(&[("etc", Entry::directory(0o755))]);
    let record = image.recorded();
    image
        .undergo(&["etc/made-and-gone".to_owned()], Vec::new())
        .expect("a tree");
    assert!(
        record
            .take_changes(&mut image)
            .expect("in its record's custody")
            .is_empty()
    );
    assert!(image.exists("/etc"));
}

/// A file with three names, `bin/a` the file and the others its names.
fn names() -> Rootfs {
    let a_name = || Entry {
        content: Content::HardLink("bin/a".to_owned()),
        ..Entry::file("", 0o755)
    };
    given(&[
        ("bin", Entry::directory(0o755)),
        ("bin/a", Entry::file("old", 0o755)),
        ("bin/b", a_name()),
        ("bin/c", a_name()),
    ])
}

/// What is at a path, read without following a hard link.
fn content(image: &Rootfs, path: &str) -> Content {
    image.entries()[path].content.clone()
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn the_names_a_file_has_left_keep_what_it_held() {
    // An overlay copies a file up to change it: the name changed is a file of
    // its own from then on, and the others keep the old contents together.

    let mut image = names();
    let record = image.recorded();
    image
        .undergo(&[], left(&[("bin/a", Entry::file("new", 0o755))]))
        .expect("a tree");
    assert_eq!(content(&image, "bin/a"), Content::File(b"new".to_vec()));
    assert_eq!(content(&image, "bin/b"), Content::File(b"old".to_vec()));
    assert_eq!(
        content(&image, "bin/c"),
        Content::HardLink("bin/b".to_owned())
    );
    assert_eq!(
        record
            .take_changes(&mut image)
            .expect("in its record's custody")
            .into_iter()
            .collect::<Vec<_>>(),
        ["bin/a", "bin/b", "bin/c"]
    );

    // The file's first name taken away: the same.
    let mut image = names();
    image
        .undergo(&["bin/a".to_owned()], Vec::new())
        .expect("a tree");
    assert_eq!(content(&image, "bin/b"), Content::File(b"old".to_vec()));
    assert_eq!(
        content(&image, "bin/c"),
        Content::HardLink("bin/b".to_owned())
    );

    // Another name changed: the file and its other name are as they were.
    let mut image = names();
    image
        .undergo(&[], left(&[("bin/c", Entry::file("own", 0o755))]))
        .expect("a tree");
    assert_eq!(content(&image, "bin/a"), Content::File(b"old".to_vec()));
    assert_eq!(
        content(&image, "bin/b"),
        Content::HardLink("bin/a".to_owned())
    );
    assert_eq!(content(&image, "bin/c"), Content::File(b"own".to_vec()));

    // And names the programs gave a file are what they left, whatever the
    // file had before: both copied up, linked again up there.
    let mut image = names();
    image
        .undergo(
            &[],
            left(&[
                ("bin/a", Entry::file("new", 0o755)),
                (
                    "bin/b",
                    Entry {
                        content: Content::HardLink("bin/a".to_owned()),
                        ..Entry::file("", 0o755)
                    },
                ),
            ]),
        )
        .expect("a tree");
    assert_eq!(
        content(&image, "bin/b"),
        Content::HardLink("bin/a".to_owned())
    );
    assert_eq!(content(&image, "bin/c"), Content::File(b"old".to_vec()));
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_file_the_programs_did_not_change_keeps_its_names() {
    // Copied up and left as it was, and a path beside it: its names are all
    // still its own.
    let mut image = names();
    let record = image.recorded();
    image
        .undergo(
            &[],
            left(&[
                ("bin/a", Entry::file("old", 0o755)),
                ("bin/d", Entry::file("beside", 0o755)),
            ]),
        )
        .expect("a tree");
    assert_eq!(
        content(&image, "bin/b"),
        Content::HardLink("bin/a".to_owned())
    );
    assert_eq!(
        record
            .take_changes(&mut image)
            .expect("in its record's custody")
            .into_iter()
            .collect::<Vec<_>>(),
        ["bin/d"]
    );

    // Every name taken: nothing is left to keep it.
    let mut image = names();
    image
        .undergo(
            &["bin/a".to_owned(), "bin/b".to_owned(), "bin/c".to_owned()],
            Vec::new(),
        )
        .expect("a tree");
    assert_eq!(image.len(), 1);
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_record_that_is_no_tree_changes_nothing() {
    let mut image = given(&[
        ("etc", Entry::directory(0o755)),
        ("etc/motd", Entry::file("old\n", 0o644)),
    ]);
    for (gone, kept) in [
        (
            Vec::new(),
            left(&[("etc/motd/inside", Entry::file("x", 0o644))]),
        ),
        (
            vec!["etc".to_owned()],
            left(&[("etc/new", Entry::file("x", 0o644))]),
        ),
        (
            Vec::new(),
            left(&[(
                "etc/link",
                Entry {
                    content: Content::HardLink("etc/missing".to_owned()),
                    ..Entry::file("", 0o644)
                },
            )]),
        ),
        (
            Vec::new(),
            left(&[("etc/../escape", Entry::file("x", 0o644))]),
        ),
        (
            Vec::new(),
            left(&[("/etc/written-as-a-path", Entry::file("x", 0o644))]),
        ),
    ] {
        assert!(image.undergo(&gone, kept).is_err());
        assert!(image.changes().is_empty(), "nothing was changed");
        assert_eq!(image.read("/etc/motd").expect("still there"), b"old\n");
    }
    // A name written as a path is refused by its own name, not by the
    // directories it would imply: `/` above it is no part of the record.
    let Err(Error::Unusable { path, why }) = image.undergo(
        &[],
        left(&[("/etc/written-as-a-path", Entry::file("x", 0o644))]),
    ) else {
        panic!("a name written as a path is laid");
    };
    assert_eq!(path, "//etc/written-as-a-path");
    assert!(
        why.contains("not written the way the image writes names"),
        "{why}"
    );
}

#[test]
fn a_mark_says_what_changed_since_it_and_only_of_its_own_tree() {
    let mut image = given(&[("etc", Entry::directory(0o755))]);
    let record = image.recorded();
    let mark = image.mark();
    assert_eq!(image.since(mark), Some(BTreeSet::new()));

    image.write("/etc/a", b"a", 0o644).expect("written");
    image.write("/srv/b", b"b", 0o644).expect("written");
    // Taking the step's changes is the engine's business, not the mark's.
    record
        .take_changes(&mut image)
        .expect("in its record's custody");
    image.remove("/etc/a").expect("removed");
    assert_eq!(
        image
            .since(mark)
            .expect("its own tree")
            .into_iter()
            .collect::<Vec<_>>(),
        ["etc/a", "srv", "srv/b"],
        "written, made on the way, and taken away again"
    );
    let later = image.mark();
    image.write("/srv/b", b"c", 0o644).expect("written");
    assert_eq!(
        image
            .since(later)
            .expect("its own tree")
            .into_iter()
            .collect::<Vec<_>>(),
        ["srv/b"]
    );
    assert_eq!(Rootfs::new().since(mark), None, "another tree's mark");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_directory_made_where_there_was_none_is_told_apart_from_one_that_was_changed() {
    let mut image = Rootfs::new();
    let record = image.recorded();
    image
        .write("/etc/hostname", b"gw\n", 0o644)
        .expect("written");
    record
        .take_changes(&mut image)
        .expect("in its record's custody");

    image
        .write("/etc/deep/er/file", b"x", 0o644)
        .expect("written");
    image.put("/etc", Entry::directory(0o700)).expect("put");
    assert_eq!(
        image.new_directories().iter().collect::<Vec<_>>(),
        ["etc/deep", "etc/deep/er"],
        "the two that were not there -- not /etc, which was, and was changed"
    );
    assert!(
        record
            .take_changes(&mut image)
            .expect("in its record's custody")
            .contains("etc")
    );
    assert!(
        image.new_directories().is_empty(),
        "and forgotten with the changes"
    );

    // And in a tree that came back from the sandbox.
    let back = Rootfs::seeded(
        [
            ("etc".to_owned(), Entry::directory(0o755)),
            ("etc/hostname".to_owned(), Entry::file("gw\n", 0o644)),
            ("srv".to_owned(), Entry::directory(0o755)),
            ("srv/file".to_owned(), Entry::file("x", 0o644)),
        ]
        .into(),
    )
    .expect("a tree the image can hold");
    image
        .undergo(&[], back.into_entries().into_iter().collect())
        .expect("a tree");
    assert_eq!(image.new_directories().iter().collect::<Vec<_>>(), ["srv"]);
}

// --- what is refused ---------------------------------------------------

#[test]
fn a_path_that_tries_to_leave_the_image_is_refused() {
    let mut rootfs = Rootfs::new();

    for (path, expected) in [
        ("../outside", "absolute"),
        ("etc/relative", "absolute"),
        ("/etc/../../outside", "`..`"),
        ("/../outside", "`..`"),
        ("/etc//thing", "empty component"),
    ] {
        let Err(error) = rootfs.write(path, b"x", 0o644) else {
            panic!("{path} should be refused");
        };
        assert!(
            error.to_string().contains(expected),
            "for {path} expected {expected:?}, got: {}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_refusal_names_the_path_the_module_wrote() {
    // Not a normalised form. The module can go and fix the one it wrote.
    let mut rootfs = Rootfs::new();
    let Err(Error::Unusable { path, .. }) = rootfs.write("/etc/../../outside", b"x", 0o644) else {
        panic!("should be refused");
    };
    assert_eq!(path, "/etc/../../outside");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_path_through_a_symbolic_link_is_refused_and_the_link_is_named() {
    // Following it would let a link a package shipped decide where a
    // module writes -- /lib pointing at usr/lib, say, which is exactly what a
    // Debian root filesystem has.
    let mut rootfs = Rootfs::seeded(
        [(
            "lib".to_owned(),
            Entry {
                content: Content::Symlink("usr/lib".to_owned()),
                mode: 0o777,
                owner: Owner::ROOT,
                xattrs: BTreeMap::new(),
            },
        )]
        .into(),
    )
    .expect("a tree the image can hold");

    let Err(Error::ThroughLink { path, link, target }) =
        rootfs.write("/lib/thing/thing.conf", b"x", 0o644)
    else {
        panic!("a path through a link should be refused");
    };
    assert_eq!(path, "/lib/thing/thing.conf");
    assert_eq!(link, "lib");
    assert_eq!(target, "usr/lib", "and says where it would have gone");
}

#[test]
fn writing_onto_a_symbolic_link_is_refused_too() {
    // The last component counts as much as the ones before it: a link at the
    // destination is the classic way to have a write land somewhere else.
    let mut rootfs = Rootfs::new();
    rootfs.link("/etc/passwd", "/etc/shadow").expect("the link");

    let error = rootfs
        .write("/etc/passwd", b"root:x:0:0\n", 0o644)
        .expect_err("a link at the destination");
    assert!(
        error.to_string().contains("symbolic link"),
        "{}",
        atomos_error::said(&error)
    );
    let Error::ThroughLink { link, target, .. } = error else {
        panic!("{}", atomos_error::said(&error));
    };
    assert_eq!((link.as_str(), target.as_str()), ("passwd", "/etc/shadow"));
}

#[test]
fn what_a_module_wrote_is_told_apart_from_what_was_done_for_the_packages() {
    // A module's write is the step's and the module's own; one put back as
    // it was before -- by code acting for the packages -- is the step's
    // alone, and the record of the module's says what it said before.
    let mut image = Rootfs::new();
    image
        .write("/etc/hostname", b"gw\n", 0o644)
        .expect("written");
    let before = image.by_modules().clone();
    image
        .write("/etc/apt/sources.list", b"deb\n", 0o644)
        .expect("written");
    assert!(image.changes().contains("etc/apt/sources.list"));
    assert!(image.by_modules().contains("etc/apt/sources.list"));
    image.by_modules_as_before(before);
    assert!(!image.by_modules().contains("etc/apt/sources.list"));
    assert!(image.by_modules().contains("etc/hostname"));
    assert!(
        image.changes().contains("etc/apt/sources.list"),
        "still the step's"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn an_entry_put_back_is_there_as_it_was_and_is_a_change() {
    let mut image = Rootfs::new();
    let link = Entry {
        content: Content::Symlink("/usr/share/zoneinfo/UTC".to_owned()),
        mode: 0o777,
        owner: Owner::ROOT,
        xattrs: BTreeMap::new(),
    };
    image.restore("/etc/localtime", link).expect("put back");
    assert_eq!(
        image.entry("/etc/localtime").expect("there").content,
        Content::Symlink("/usr/share/zoneinfo/UTC".to_owned())
    );
    assert!(image.changes().contains("etc/localtime"));
    assert!(image.by_modules().is_empty(), "nobody's module wrote it");
}

#[test]
fn a_path_through_a_file_is_refused_and_says_what_is_in_the_way() {
    let mut rootfs = Rootfs::new();
    rootfs
        .write("/etc/hostname", b"gw\n", 0o644)
        .expect("write");

    let Err(Error::ThroughFile { part, what, .. }) =
        rootfs.write("/etc/hostname/thing", b"x", 0o644)
    else {
        panic!("a path through a file should be refused");
    };
    assert_eq!((part.as_str(), what), ("hostname", "a file"));
}

#[test]
fn a_directory_is_not_replaced_by_a_file_without_saying_so() {
    // A module that turns a directory into a file has almost certainly
    // misunderstood what is there.
    let mut rootfs = Rootfs::new();
    rootfs
        .write("/etc/ssh/sshd_config.d/x", b"a", 0o644)
        .expect("write");

    let error = rootfs
        .write("/etc/ssh/sshd_config.d", b"not a directory", 0o644)
        .expect_err("a directory is there");
    assert!(
        error.to_string().contains("already a directory"),
        "{}",
        atomos_error::said(&error)
    );

    let error = rootfs
        .link("/etc/ssh/sshd_config.d", "elsewhere")
        .expect_err("a directory is there");
    assert!(
        error.to_string().contains("already a directory"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_directory_cannot_be_made_where_something_else_already_is() {
    // Every kind gets its own answer, because "something is in the way" is not
    // something a module can act on and "a symbolic link is" is.
    let mut rootfs = Rootfs::seeded(
        [
            ("etc/hostname".to_owned(), Entry::file("gw\n", 0o644)),
            ("usr/bin/dash".to_owned(), Entry::file("a shell", 0o755)),
            (
                "bin".to_owned(),
                Entry {
                    content: Content::Symlink("usr/bin".to_owned()),
                    mode: 0o777,
                    owner: Owner::ROOT,
                    xattrs: BTreeMap::new(),
                },
            ),
            (
                "usr/bin/sh".to_owned(),
                Entry {
                    content: Content::HardLink("usr/bin/dash".to_owned()),
                    mode: 0o755,
                    owner: Owner::ROOT,
                    xattrs: BTreeMap::new(),
                },
            ),
        ]
        .into(),
    )
    .expect("a tree the image can hold");

    for (path, what) in [
        ("/etc/hostname", "a file"),
        ("/bin", "a symbolic link"),
        ("/usr/bin/sh", "a hard link"),
    ] {
        let error = rootfs
            .directory(path, 0o755, Owner::ROOT)
            .expect_err("something is already there");
        assert!(
            error.to_string().contains(what),
            "for {path}: {}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_link_cannot_replace_something_that_is_not_a_link() {
    let mut rootfs = Rootfs::new();
    rootfs
        .write("/etc/hostname", b"gw\n", 0o644)
        .expect("write");
    rootfs
        .write("/usr/bin/dash", b"a shell", 0o755)
        .expect("write");
    rootfs
        .put(
            "/usr/bin/sh",
            Entry {
                content: Content::HardLink("usr/bin/dash".to_owned()),
                mode: 0o755,
                owner: Owner::ROOT,
                xattrs: BTreeMap::new(),
            },
        )
        .expect("a hard link");

    for (path, what) in [
        ("/etc/hostname", "a file"),
        ("/etc", "a directory"),
        ("/usr/bin/sh", "a hard link"),
    ] {
        let error = rootfs.link(path, "elsewhere").expect_err("occupied");
        assert!(
            error.to_string().contains(what),
            "for {path}: {}",
            atomos_error::said(&error)
        );
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_path_through_a_hard_link_is_refused_like_a_path_through_a_file() {
    // A hard link is another name for a file, so a path through one is a path
    // through a file -- and the message says which, because the two are fixed
    // differently.
    let mut rootfs = Rootfs::seeded(
        [
            ("usr/bin/dash".to_owned(), Entry::file("a shell", 0o755)),
            (
                "usr/bin/sh".to_owned(),
                Entry {
                    content: Content::HardLink("usr/bin/dash".to_owned()),
                    mode: 0o755,
                    owner: Owner::ROOT,
                    xattrs: BTreeMap::new(),
                },
            ),
        ]
        .into(),
    )
    .expect("a tree the image can hold");

    let Err(Error::ThroughFile { part, what, .. }) = rootfs.write("/usr/bin/sh/thing", b"x", 0o644)
    else {
        panic!("a path through a hard link should be refused");
    };
    assert_eq!((part.as_str(), what), ("sh", "a hard link"));
}

#[test]
fn a_file_may_replace_a_file_but_not_a_directory() {
    // The one replacement that is refused is the one that almost certainly
    // means the module misunderstood what is there.
    let mut rootfs = Rootfs::new();
    rootfs.write("/srv/thing", b"a", 0o644).expect("write");
    rootfs.write("/srv/thing", b"b", 0o644).expect("again");

    let error = rootfs
        .write("/srv", b"not a directory", 0o644)
        .expect_err("a directory is there");
    assert!(
        error.to_string().contains("already a directory"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_link_still_cannot_be_made_through_a_link() {
    // Only the last component is unchecked. A directory on the way that is a
    // link would still let a package decide where this lands.
    let mut rootfs = Rootfs::new();
    rootfs.link("/etc/elsewhere", "/proc/self").expect("a link");

    let error = rootfs
        .link("/etc/elsewhere/thing", "../x")
        .expect_err("through a link");
    assert!(
        error.to_string().contains("symbolic link"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn the_image_root_and_a_trailing_slash_are_refused_everywhere() {
    // Both name a directory rather than a thing to put in one, and neither a
    // file nor a link is what the caller meant by them.
    let mut rootfs = Rootfs::new();

    for path in ["/", "/etc/"] {
        assert!(rootfs.write(path, b"x", 0o644).is_err(), "write {path}");
        assert!(rootfs.link(path, "x").is_err(), "link {path}");
        assert!(
            rootfs.directory(path, 0o755, Owner::ROOT).is_err(),
            "directory {path}"
        );
    }
    assert!(
        rootfs
            .write("/", b"x", 0o644)
            .unwrap_err()
            .to_string()
            .contains("image root"),
        "the message says which of the two it was"
    );
}

#[test]
fn a_path_that_cannot_be_used_is_not_there_rather_than_answering_twice() {
    // `exists` returning true for a path `write` would refuse would invite a
    // caller to act on a path it may not use.
    let mut rootfs = Rootfs::new();
    assert!(!rootfs.exists("../outside"));
    assert!(rootfs.read("../outside").is_none());
    assert!(rootfs.remove("../outside").is_err());
}

#[test]
fn reading_something_that_is_not_a_file_is_nothing_to_read() {
    // One answer for every way of having nothing to read, because they all
    // mean the same thing to the caller.
    let mut rootfs = Rootfs::new();
    rootfs
        .directory("/etc", 0o755, Owner::ROOT)
        .expect("a directory");
    rootfs.link("/bin", "usr/bin").expect("a link");

    assert!(rootfs.read("/etc").is_none());
    assert!(rootfs.read("/bin").is_none());
    assert!(rootfs.read("/nothing").is_none());
    assert!(rootfs.exists("/bin"), "it is there; it is just not a file");
}

// --- what the packer is handed -----------------------------------------

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn an_image_that_was_seeded_carries_what_it_was_seeded_with() {
    // A tree read back from the sandbox is handed over rather than copied: a
    // Debian root filesystem is several hundred megabytes.
    let rootfs = Rootfs::seeded(
        [
            ("etc".to_owned(), Entry::directory(0o755)),
            (
                "etc/os-release".to_owned(),
                Entry::file("ID=atomos\n", 0o644),
            ),
        ]
        .into(),
    )
    .expect("a tree the image can hold");

    assert_eq!(rootfs.len(), 2);
    assert!(!rootfs.is_empty());
    assert_eq!(
        rootfs.read("/etc/os-release").expect("read"),
        b"ID=atomos\n"
    );
    assert_eq!(
        rootfs.entries().keys().collect::<Vec<_>>(),
        ["etc", "etc/os-release"],
        "in path order, without a leading slash, which is what the packer wants"
    );
}

#[test]
fn an_empty_image_is_empty() {
    let rootfs = Rootfs::new();
    assert!(rootfs.is_empty());
    assert_eq!(rootfs.len(), 0);
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_tree_from_outside_is_held_to_what_a_module_is_held_to() {
    // A layer is somebody else's tar file, and the tree is written out onto
    // the build machine as it stands: a name with `..` in it, a file below a
    // link, a hard link to something that is not there would each be written
    // somewhere the tree does not describe.
    let link = |target: &str| Entry {
        content: Content::Symlink(target.to_owned()),
        mode: 0o777,
        owner: Owner::ROOT,
        xattrs: BTreeMap::new(),
    };
    let hard = |target: &str| Entry {
        content: Content::HardLink(target.to_owned()),
        mode: 0o755,
        owner: Owner::ROOT,
        xattrs: BTreeMap::new(),
    };
    let refused = |entries: Vec<(&str, Entry)>| {
        Rootfs::seeded(
            entries
                .into_iter()
                .map(|(path, entry)| (path.to_owned(), entry))
                .collect(),
        )
        .expect_err("not a tree the image can hold")
    };

    assert!(matches!(
        refused(vec![("../outside", Entry::file("x", 0o644))]),
        Error::Unusable { .. }
    ));
    assert!(matches!(
        refused(vec![("etc//passwd", Entry::file("x", 0o644))]),
        Error::Unusable { .. }
    ));
    let error = refused(vec![("/etc/passwd", Entry::file("x", 0o644))]);
    assert!(
        error
            .to_string()
            .contains("not written the way the image writes names"),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused(vec![
        ("evil", link("../../outside")),
        ("evil/through", Entry::file("x", 0o644)),
    ]);
    assert!(
        matches!(&error, Error::ThroughFile { part, .. } if part == "evil"),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused(vec![("usr/bin/sh", hard("/etc/passwd"))]);
    assert!(
        matches!(error, Error::Unlinked { .. }),
        "{}",
        atomos_error::said(&error)
    );
    let error = refused(vec![
        ("usr/bin", Entry::directory(0o755)),
        ("usr/bin/sh", hard("usr/bin")),
    ]);
    assert!(
        error.to_string().contains("not a file in the image"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_hard_link_a_module_makes_names_a_file_that_is_there() {
    let mut rootfs = Rootfs::new();
    let link = Entry {
        content: Content::HardLink("usr/bin/dash".to_owned()),
        mode: 0o755,
        owner: Owner::ROOT,
        xattrs: BTreeMap::new(),
    };
    let error = rootfs
        .put("/usr/bin/sh", link.clone())
        .expect_err("nothing to link to yet");
    assert!(
        matches!(error, Error::Unlinked { .. }),
        "{}",
        atomos_error::said(&error)
    );

    rootfs
        .write("/usr/bin/dash", b"a shell", 0o755)
        .expect("written");
    rootfs.put("/usr/bin/sh", link).expect("now there is");
}

// --- a tree taken apart into its places, and put together -----------------

/// A hard link to the file `target`, a key of the tree it is put in.
fn hard_linked_to(target: &str) -> Entry {
    Entry {
        content: Content::HardLink(target.to_owned()),
        ..Entry::file(Vec::new(), 0o644)
    }
}

/// Requirement: a tree is taken apart into the places at its top, each the
/// tree below its name with its hard links within it, and a hard link across
/// two places is refused, naming both. Technique: equivalence partitioning --
/// a place with a file, a link and a directory, a place of a file at the top,
/// a link across places. Oracle: the places' entries, written out by hand.
#[test]
fn a_tree_is_taken_apart_into_its_places() {
    let mut tree = Rootfs::new();
    tree.write("/destination/usr/lib/a", b"a", 0o755)
        .expect("a file");
    tree.put(
        "/destination/usr/lib/b",
        hard_linked_to("destination/usr/lib/a"),
    )
    .expect("a hard link");
    tree.link("/destination/usr/lib/c", "a").expect("a link");
    tree.write("/switches", b"s", 0o644).expect("a file");
    let places = tree.places().expect("no link across places");
    assert_eq!(
        places.keys().map(String::as_str).collect::<Vec<_>>(),
        ["destination", "switches"]
    );
    let destination = places["destination"].entries();
    assert_eq!(
        destination.keys().map(String::as_str).collect::<Vec<_>>(),
        ["usr", "usr/lib", "usr/lib/a", "usr/lib/b", "usr/lib/c"]
    );
    assert_eq!(
        destination["usr/lib/b"].content,
        Content::HardLink("usr/lib/a".to_owned())
    );
    assert!(
        places["switches"].is_empty(),
        "a file at the top holds nothing below it"
    );

    tree.write("/debug/a.debug", b"d", 0o644).expect("a file");
    tree.put("/debug/b.debug", hard_linked_to("destination/usr/lib/a"))
        .expect("a hard link");
    let crossing = tree.places().expect_err("a link across places");
    assert_eq!(
        (crossing.path.as_str(), crossing.target.as_str()),
        ("debug/b.debug", "destination/usr/lib/a")
    );
    assert_eq!(
        crossing.to_string(),
        "/debug/b.debug is a hard link to /destination/usr/lib/a, in another place"
    );
}

/// Requirement: trees grafted below their names are one tree that takes
/// apart into them again, each name a directory, the hard links within each
/// re-targeted below it; a tree of one file holds it at its name. Technique:
/// a round trip. Oracle: the trees given, and `Rootfs::seeded`, which takes
/// the grafted tree's entries as a tree.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn trees_grafted_below_their_names_take_apart_into_them_again() {
    let mut debug = Rootfs::new();
    debug.write("/a.debug", b"d", 0o644).expect("a file");
    debug
        .put("/b.debug", hard_linked_to("a.debug"))
        .expect("a hard link");
    let switches = Rootfs::holding("switches", b"--disable-static\n".to_vec(), 0o644);
    assert_eq!(switches.read("/switches"), Some(&b"--disable-static\n"[..]));
    let grafted = Rootfs::grafted([("debug", &debug), ("effective", &switches)]);
    assert_eq!(
        grafted.entries()["debug/b.debug"].content,
        Content::HardLink("debug/a.debug".to_owned())
    );
    assert_eq!(grafted.entries()["effective"].content, Content::Directory);
    let reseeded = Rootfs::seeded(grafted.entries().clone()).expect("a tree");
    assert_eq!(reseeded.entries(), grafted.entries());
    let places = grafted.places().expect("its places");
    assert_eq!(places["debug"].entries(), debug.entries());
    assert_eq!(places["effective"].entries(), switches.entries());
    let taken = grafted.into_places().expect("its places, taken");
    assert_eq!(
        taken.keys().collect::<Vec<_>>(),
        places.keys().collect::<Vec<_>>()
    );
    assert_eq!(taken["debug"].entries(), debug.entries());
}

/// The names a generated tree is made of, as `Rootfs::grafted` takes them.
const GENERATED_NAMES: [&str; 3] = ["n0", "n1", "n2"];

/// Paths of a small tree: each a few of [`GENERATED_NAMES`], up to three
/// deep, with what is made there -- a file, a directory, or a link.
fn small_paths() -> impl proptest::strategy::Strategy<Value = Vec<(Vec<usize>, u8)>> {
    proptest::collection::vec(
        (
            proptest::collection::vec(0..GENERATED_NAMES.len(), 1..4),
            0u8..3,
        ),
        0..24,
    )
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Requirement: a place of a tree is a tree -- what `places` makes
    /// without checks is what `Rootfs::seeded` makes of the same entries,
    /// and grafting the places back gives the tree's entries below its top.
    /// Technique: property over generated trees of files, directories,
    /// symbolic links and hard links within a place. Oracle:
    /// `Rootfs::seeded`, the checked way in.
    #[test]
    fn every_place_of_a_tree_is_the_tree_seeded_of_its_entries(paths in small_paths()) {
        let mut tree = Rootfs::new();
        let mut files: Vec<String> = Vec::new();
        for (parts, kind) in paths {
            let names: Vec<&str> = parts.iter().map(|part| GENERATED_NAMES[*part]).collect();
            let key = names.join("/");
            let path = format!("/{key}");
            let same_place = |file: &&String| file.split('/').next() == key.split('/').next();
            // What a tree refuses -- a path below a file -- is refused here
            // too: the tree stays a tree.
            let _: Result<(), Error> = match kind {
                0 => tree.write(&path, key.as_bytes(), 0o644).map(|()| files.push(key.clone())),
                1 => tree.directory(&path, 0o755, Owner::ROOT),
                _ => match files.iter().find(same_place) {
                    Some(first) if *first != key => tree.put(&path, hard_linked_to(first)),
                    _ => tree.link(&path, "n0"),
                },
            };
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
        )]
        let whole = Rootfs::seeded(tree.entries().clone());
        proptest::prop_assume!(whole.is_ok());
        let places = tree.places().expect("no link crosses a place");
        for (name, place) in &places {
            #[expect(
                clippy::disallowed_methods,
                reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
            )]
            let seeded = Rootfs::seeded(place.entries().clone()).expect("a place is a tree");
            proptest::prop_assert_eq!(seeded.entries(), place.entries(), "{}", name);
        }
        let named: Vec<(&'static str, &Rootfs)> = GENERATED_NAMES
            .iter()
            .filter_map(|name| places.get(*name).map(|place| (*name, place)))
            .collect();
        let grafted = Rootfs::grafted(named);
        let below = |tree: &Rootfs| -> BTreeMap<String, Entry> {
            (tree.entries().iter())
                .filter(|(path, _)| path.contains('/'))
                .map(|(path, entry)| (path.clone(), entry.clone()))
                .collect()
        };
        proptest::prop_assert_eq!(below(&grafted), below(&tree));
    }
}

// --- systemd's directories: the unit builder's -------------------------

/// The grant a test of the unit builder's way in places with, as the unit
/// builder holds it.
#[expect(
    clippy::disallowed_methods,
    reason = "the tests of the tree's one way into systemd's directories place as the unit \
              builder places (ci/owners.tsv)"
)]
const fn granted() -> UnitGrant {
    UnitGrant::issue()
}

/// A path in each of systemd's directories, and each directory itself.
fn in_systemd_s_directories() -> Vec<String> {
    atomos_config::schema::UNIT_DIRECTORIES
        .iter()
        .chain(atomos_config::schema::GENERATOR_DIRECTORIES)
        .chain(atomos_config::schema::PRESET_DIRECTORIES)
        .chain(atomos_config::schema::SHUTDOWN_AND_SLEEP_DIRECTORIES)
        .flat_map(|directory| {
            [
                (*directory).to_owned(),
                format!("{directory}/thing.service"),
                format!("{directory}/thing.service.d/10-thing.conf"),
                format!("{directory}/multi-user.target.wants/thing.service"),
            ]
        })
        .collect()
}

/// Requirement: archreview-r16 R16-5 -- a unit, a drop-in, a link that
/// enables or masks one and a generator's link are the unit builder's
/// alone, so every writer of the tree but the grant's refuses systemd's
/// directories, a file, a link and a hard link alike, before it changes
/// anything; a directory is no unit, though none is put over a unit or a
/// link, and a path beside them is no unit either. Technique: equivalence
/// partitioning over every directory systemd reads units or runs
/// generators from (the directory itself, a unit, a drop-in, an enabling
/// link), over each writer and kind of entry, and over what is there
/// already, with the boundaries beside them -- `system.conf.d`,
/// `systemd-thing`. Oracle: systemd.unit(5)'s unit search path and
/// systemd.generator(7)'s directories, as `atomos_config::schema` lists
/// them.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn every_writer_but_the_grant_refuses_systemd_s_directories_and_writes_beside_them() {
    let refused = |rootfs: &mut Rootfs, path: &str, done: Result<(), Error>| {
        let Err(Error::Reserved {
            path: said,
            class: Reserved::Units,
        }) = done
        else {
            panic!("{path} is not refused: {done:?}");
        };
        assert_eq!(said, path);
        assert!(
            rootfs.changes().is_empty(),
            "{path}: {:?}",
            rootfs.changes()
        );
        assert!(rootfs.placed_units().is_empty());
    };
    for path in in_systemd_s_directories() {
        let mut rootfs = Rootfs::new();
        rootfs.write("/etc/thing", b"x", 0o644).expect("written");
        rootfs.recorded();
        let done = rootfs.write(&path, b"[Service]\n", 0o644);
        refused(&mut rootfs, &path, done);
        let done = rootfs.link(&path, "/usr/lib/atomos/thing.service");
        refused(&mut rootfs, &path, done);
        for entry in [
            Entry::file(b"[Service]\n".to_vec(), 0o644),
            Entry::symlink("/dev/null"),
            Entry {
                content: Content::HardLink("etc/thing".to_owned()),
                ..Entry::file(Vec::new(), 0o644)
            },
        ] {
            let done = rootfs.put(&path, entry);
            refused(&mut rootfs, &path, done);
        }
        // A directory is no unit: the one a drop-in goes in is made as
        // any other.
        rootfs
            .put(&path, Entry::directory(0o755))
            .expect("a directory");
        assert_eq!(at(&rootfs, &path).content, Content::Directory);
        // But none over a unit or a link a package laid there, which it
        // would take away.
        for there in [
            Entry::file(b"[Service]\n".to_vec(), 0o644),
            Entry::symlink("/usr/lib/systemd/system/thing.service"),
        ] {
            let mut rootfs = Rootfs::new();
            rootfs.restore(&path, there.clone()).expect("laid");
            rootfs.recorded();
            let done = rootfs.put(&path, Entry::directory(0o755));
            refused(&mut rootfs, &path, done);
            assert_eq!(at(&rootfs, &path), &there);
        }
    }
    let mut rootfs = Rootfs::new();
    for beside in [
        "/etc/systemd/system.conf.d/10-thing.conf",
        "/etc/systemd/systemd-thing",
        "/usr/lib/systemd/systemd-thing",
        "/etc/systemd/systemthing.service",
    ] {
        rootfs.write(beside, b"x", 0o644).expect("beside them");
        rootfs
            .link(&format!("{beside}.link"), "/dev/null")
            .expect("beside them");
    }
    assert!(rootfs.placed_units().is_empty());
}

/// Requirement: archreview-r16 R16-5 -- what the unit builder places is in
/// the tree's record of units, each path with the entry that is there, for
/// exactly as long as nothing else changes it. Technique: state transition
/// -- placed (a file, a link over a link already there), then changed by
/// each other way a path changes (the sandbox's work, a removal, a step put
/// back from the cache), then placed again and put back by the cache as
/// the builder's. Oracle: the record's definition, `placed_units() ==` the
/// tree's own entries at the paths placed and not changed since.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn what_the_grant_places_is_the_tree_s_record_until_anything_else_changes_it() {
    let unit = "/etc/systemd/system/thing.service";
    let link = "/etc/systemd/system/multi-user.target.wants/thing.service";
    let mut rootfs = Rootfs::new();
    let file = Entry::file(b"[Service]\nExecStart=/usr/bin/thing\n".to_vec(), 0o644);
    rootfs
        .place_unit(unit, file.clone(), granted())
        .expect("placed");
    rootfs
        .place_unit(link, Entry::symlink("/dev/null"), granted())
        .expect("placed");
    rootfs
        .place_unit(link, Entry::symlink("../thing.service"), granted())
        .expect("a link replaced");
    let record = |rootfs: &Rootfs| -> Vec<(String, Entry)> {
        rootfs
            .placed_units()
            .iter()
            .map(|(path, entry)| (path.clone(), entry.clone()))
            .collect()
    };
    assert_eq!(
        record(&rootfs),
        [
            (link[1..].to_owned(), Entry::symlink("../thing.service")),
            (unit[1..].to_owned(), file.clone()),
        ]
    );
    // What a module writes through the grant is the module's, as any write.
    assert!(rootfs.by_modules().contains(&unit[1..]));

    // The sandbox's work over it: no longer the builder's.
    rootfs
        .undergo(
            &[],
            vec![(
                unit[1..].to_owned(),
                Entry::file(b"[Service]\n".to_vec(), 0o644),
            )],
        )
        .expect("undergone");
    assert_eq!(
        record(&rootfs),
        [(link[1..].to_owned(), Entry::symlink("../thing.service"))]
    );
    // Taken back by the builder: no longer anything.
    rootfs.remove_unit(link, granted()).expect("taken back");
    assert!(rootfs.placed_units().is_empty());

    // Placed again, then put back as a step left it: a restore is no
    // placing, and the cache's own is.
    rootfs
        .place_unit(unit, file.clone(), granted())
        .expect("placed");
    rootfs.restore(unit, file.clone()).expect("restored");
    assert!(rootfs.placed_units().is_empty());
    rootfs
        .restore_unit(unit, file.clone(), granted())
        .expect("restored as placed");
    assert_eq!(record(&rootfs), [(unit[1..].to_owned(), file)]);

    // A tree read from a layer holds no record of anyone's.
    let seeded = Rootfs::seeded(rootfs.entries().clone()).expect("a tree");
    assert!(seeded.placed_units().is_empty());
}

/// Requirement: archreview-r16 R16-5 -- the grant places a unit's file or
/// link in systemd's directories and nothing else, and puts it where the
/// tree's other checks allow. Technique: equivalence partitioning -- a path
/// outside systemd's directories, a directory, a hard link, a file over a
/// link, a link over a file; and a path outside put back by the cache.
/// Oracle: the grant's contract ([`Rootfs::place_unit`],
/// [`Rootfs::restore_unit`]).
#[test]
fn the_grant_places_a_unit_s_file_or_link_in_systemd_s_directories_and_nothing_else() {
    let mut rootfs = Rootfs::new();
    let unit = "/etc/systemd/system/thing.service";
    let outside = rootfs
        .place_unit(
            "/etc/thing.conf",
            Entry::file(b"x".to_vec(), 0o644),
            granted(),
        )
        .expect_err("outside");
    assert!(
        matches!(&outside, Error::Unusable { path, why } if path == "/etc/thing.conf"
            && why.contains("outside systemd's directories")),
        "{}",
        atomos_error::said(&outside)
    );
    rootfs
        .place_unit(
            "/usr/lib/systemd/system/x.service",
            Entry::file(b"x".to_vec(), 0o644),
            granted(),
        )
        .expect("placed");
    for entry in [
        Entry::directory(0o755),
        Entry {
            content: Content::HardLink("usr/lib/systemd/system/x.service".to_owned()),
            ..Entry::file(Vec::new(), 0o644)
        },
    ] {
        let refused = rootfs
            .place_unit(unit, entry, granted())
            .expect_err("no unit");
        assert!(
            matches!(&refused, Error::Unusable { why, .. } if why.contains("neither a file nor a link")),
            "{}",
            atomos_error::said(&refused)
        );
    }
    rootfs
        .place_unit(unit, Entry::symlink("/dev/null"), granted())
        .expect("a mask");
    let over_a_link = rootfs
        .place_unit(unit, Entry::file(b"x".to_vec(), 0o644), granted())
        .expect_err("a link at the place");
    assert!(
        matches!(over_a_link, Error::ThroughLink { .. }),
        "{}",
        atomos_error::said(&over_a_link)
    );
    let link = "/etc/systemd/system/a.service";
    rootfs
        .place_unit(link, Entry::file(b"x".to_vec(), 0o644), granted())
        .expect("a file");
    let over_a_file = rootfs
        .place_unit(link, Entry::symlink("/dev/null"), granted())
        .expect_err("a file at the place");
    assert!(
        matches!(over_a_file, Error::Occupied { .. }),
        "{}",
        atomos_error::said(&over_a_file)
    );
    let restored = rootfs
        .restore_unit(
            "/etc/thing.conf",
            Entry::file(b"x".to_vec(), 0o644),
            granted(),
        )
        .expect_err("outside");
    assert!(
        matches!(restored, Error::Unusable { .. }),
        "{}",
        atomos_error::said(&restored)
    );
    assert!(!rootfs.exists("/etc/thing.conf"));
}

/// Requirement: archreview-r16 R16-5 -- a link or a file above one of
/// systemd's directories decides where what systemd reads there is, so it
/// is refused as a unit is; a directory there is made as any. Technique:
/// boundary values -- each directory's every ancestor, and a name beside
/// one (`/usr/libexec`, `/etc/systemd-thing`). Oracle: the directories
/// `atomos_config::schema` lists, and their ancestors.
#[test]
fn a_link_or_a_file_above_systemd_s_directories_is_refused_and_a_directory_is_not() {
    let mut ancestors: BTreeSet<String> = BTreeSet::new();
    for directory in atomos_config::schema::UNIT_DIRECTORIES
        .iter()
        .chain(atomos_config::schema::GENERATOR_DIRECTORIES)
        .chain(atomos_config::schema::PRESET_DIRECTORIES)
        .chain(atomos_config::schema::SHUTDOWN_AND_SLEEP_DIRECTORIES)
    {
        let key = directory.trim_start_matches('/');
        ancestors.extend(
            key.match_indices('/')
                .map(|(at, _)| format!("/{}", &key[..at])),
        );
    }
    assert!(ancestors.contains("/usr/local/lib/systemd") && ancestors.contains("/lib"));
    for above in &ancestors {
        let mut rootfs = Rootfs::new();
        let Err(Error::Reserved {
            path,
            class: Reserved::Units,
        }) = rootfs.link(above, "/opt/units")
        else {
            panic!("a link at {above} is not refused");
        };
        assert_eq!(&path, above);
        let refused = rootfs.write(above, b"x", 0o644);
        assert!(
            matches!(
                refused,
                Err(Error::Reserved {
                    class: Reserved::Units,
                    ..
                })
            ),
            "{above}"
        );
        assert!(rootfs.changes().is_empty(), "{above}");
        rootfs
            .directory(above, 0o755, Owner::ROOT)
            .expect("a directory");
    }
    let mut rootfs = Rootfs::new();
    for beside in ["/usr/libexec", "/etc/systemd-thing", "/usr/local/libx"] {
        rootfs.link(beside, "/opt/elsewhere").expect("beside them");
    }
}

/// Requirement: archreview-r16 R16-5 -- what the unit builder placed is
/// taken away only by the builder: a drop-in that holds a package's unit
/// to the baseline, or a mask, removed by another writer would lift what
/// it holds, and the record would not see it go. Technique: state
/// transition -- placed, then removed by the path, by a directory above
/// it, and by the grant; and a path no builder placed, removed as ever.
/// Oracle: the grant's contract ([`Rootfs::remove_unit`]) and the record.
#[test]
fn what_the_builder_placed_is_taken_away_by_its_grant_alone() {
    let drop_in = "/etc/systemd/system/ssh.service.d/10-atomos.conf";
    let mut rootfs = Rootfs::new();
    rootfs
        .place_unit(
            drop_in,
            Entry::file(b"[Service]\n".to_vec(), 0o644),
            granted(),
        )
        .expect("placed");
    rootfs.recorded();
    for path in [drop_in, "/etc/systemd/system/ssh.service.d", "/etc/systemd"] {
        let Err(Error::Reserved {
            path: said,
            class: Reserved::Units,
        }) = rootfs.remove(path)
        else {
            panic!("{path} is taken away past the builder");
        };
        assert_eq!(said, path);
        assert!(rootfs.changes().is_empty(), "{path}");
    }
    assert_eq!(
        rootfs
            .remove_unit("/etc/systemd/system/ssh.service.d", granted())
            .expect("taken back"),
        2
    );
    assert!(!rootfs.exists(drop_in));
    assert!(rootfs.placed_units().is_empty());
}

/// Requirement: archreview-r16 R16-5 (review finding 1) -- what a package
/// ships in or above systemd's directories is taken away by no writer of
/// the tree's: Debian's mask of `sudo.service` taken away starts the unit
/// the System V generator makes of `/etc/init.d/sudo`, with no baseline
/// and in no record, and a package's drop-in taken away loosens its unit.
/// Technique: equivalence partitioning over what a removal would take -- a
/// package's link, a package's file, a directory holding one, a link above
/// the directories, an empty directory among them -- and a package's own
/// tree, where they are the package's. Oracle: the tree as it was, and the
/// refusal naming the path asked for.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_package_s_unit_mask_or_link_above_them_is_taken_away_by_no_writer() {
    let mask = "usr/lib/systemd/system/sudo.service";
    let drop_in = "usr/lib/systemd/system/getty@.service.d/10-debian.conf";
    let mut rootfs = Rootfs::new();
    rootfs
        .undergo(
            &[],
            vec![
                ("lib".to_owned(), Entry::symlink("usr/lib")),
                (mask.to_owned(), Entry::symlink("/dev/null")),
                (
                    drop_in.to_owned(),
                    Entry::file(b"[Service]\n".to_vec(), 0o644),
                ),
                (
                    "etc/systemd/system/empty.target.wants".to_owned(),
                    Entry::directory(0o755),
                ),
            ],
        )
        .expect("laid as a package lays it");
    rootfs.recorded();
    let before = rootfs.entries().clone();
    for path in [
        "/usr/lib/systemd/system/sudo.service",
        "/usr/lib/systemd/system/getty@.service.d/10-debian.conf",
        "/usr/lib/systemd/system/getty@.service.d",
        "/usr/lib/systemd",
        "/usr",
        "/lib",
    ] {
        let Err(Error::Reserved {
            path: said,
            class: Reserved::Units,
        }) = rootfs.remove(path)
        else {
            panic!("{path} is taken away past the package manager");
        };
        assert_eq!(said, path);
        assert_eq!(rootfs.entries(), &before, "{path}");
    }
    // A directory is no unit, and one with nothing in it goes as ever.
    assert_eq!(
        rootfs
            .remove("/etc/systemd/system/empty.target.wants")
            .expect("removed"),
        1
    );
    // A package's own tree holds its units as a package does.
    let mut package = Rootfs::payload();
    package
        .write("/usr/lib/systemd/system/x.service", b"[Service]\n", 0o644)
        .expect("a package's unit");
    assert_eq!(
        package
            .remove("/usr/lib/systemd/system/x.service")
            .expect("removed"),
        1
    );
}

/// Requirement: archreview-r16 R16-5 -- the sandbox hands back every path
/// it was given, changed or not, and one it did not change is still what
/// the builder placed. Technique: equivalence partitioning -- the same
/// entry handed back, and another. Oracle: the record's definition, the
/// builder's entries the tree still has.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn what_the_sandbox_hands_back_unchanged_is_still_the_builder_s() {
    let unit = "/etc/systemd/system/thing.service";
    let file = Entry::file(b"[Service]\n".to_vec(), 0o644);
    let mut rootfs = Rootfs::new();
    rootfs
        .place_unit(unit, file.clone(), granted())
        .expect("placed");
    rootfs
        .undergo(&[], vec![(unit[1..].to_owned(), file.clone())])
        .expect("handed back as it was");
    assert_eq!(rootfs.placed_units().get(&unit[1..]), Some(&file));
    rootfs
        .undergo(
            &[],
            vec![(
                unit[1..].to_owned(),
                file.clone().owned_by(Owner::user(1000, 1000)),
            )],
        )
        .expect("handed back another's");
    assert!(rootfs.placed_units().is_empty());
}

/// Requirement: archreview-r16 R16-5 -- a package's tree holds its own
/// units, as a package does, and nothing in it is the builder's; an image
/// does not. Technique: equivalence partitioning -- the same unit and
/// enabling link written into a package's tree and into an image. Oracle:
/// [`Rootfs::payload`]'s contract.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_package_s_tree_holds_its_units_and_an_image_refuses_them() {
    let unit = "/usr/lib/systemd/system/zfs-zed.service";
    let link = "/etc/systemd/system/zed.service";
    let mut payload = Rootfs::payload();
    payload
        .write(unit, b"[Service]\n", 0o644)
        .expect("a package's unit");
    payload
        .link(link, "/usr/lib/systemd/system/zfs-zed.service")
        .expect("its alias");
    assert!(payload.exists(unit) && payload.exists(link));
    assert!(payload.placed_units().is_empty());
    let mut image = Rootfs::new();
    assert!(matches!(
        image.write(unit, b"[Service]\n", 0o644),
        Err(Error::Reserved {
            class: Reserved::Units,
            ..
        })
    ));
}

/// Requirement: archreview-r16 R16-5 (review finding 7) -- what the
/// package manager leaves below a directory nobody names is put in with
/// that directory, as a write makes it, so that no caller builds the
/// directories above a package's file itself; a directory the record takes
/// away stays away. Technique: equivalence partitioning -- directories
/// missing, one there, one taken away. Oracle: the write's own rule for a
/// directory it needs ([`atomos_modulekit::rootfs::IMPLIED_DIRECTORY_MODE`],
/// [`Rootfs::new_directories`]).
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn what_is_kept_below_a_directory_nobody_names_comes_with_the_directory() {
    let mut rootfs = Rootfs::new();
    rootfs.directory("/usr", 0o700, Owner::ROOT).expect("made");
    rootfs.recorded();
    rootfs
        .undergo(
            &[],
            vec![(
                "usr/lib/systemd/system/x.service".to_owned(),
                Entry::file(b"[Service]\n".to_vec(), 0o644),
            )],
        )
        .expect("laid as a package lays it");
    let entries = rootfs.entries();
    for made in ["usr/lib", "usr/lib/systemd", "usr/lib/systemd/system"] {
        assert_eq!(
            entries[made],
            Entry::directory(atomos_modulekit::rootfs::IMPLIED_DIRECTORY_MODE),
            "{made}"
        );
        assert!(rootfs.new_directories().contains(made), "{made}");
    }
    assert_eq!(entries["usr"].mode, 0o700, "what was there stays");
    assert!(
        rootfs.placed_units().is_empty(),
        "a package's, no builder's"
    );
    let before = rootfs.entries().clone();
    assert!(
        rootfs
            .undergo(
                &["usr/lib".to_owned()],
                vec![("usr/lib/kept".to_owned(), Entry::file(b"x".to_vec(), 0o644))],
            )
            .is_err(),
        "below what the record takes away"
    );
    assert_eq!(rootfs.entries(), &before);
}

/// Requirement: archreview-r16 R16-5 (its review's fix round) -- the unit
/// builder's grant takes away what the builder placed and the links a
/// package's script made to start a unit, and nothing else: no path
/// outside systemd's directories, and no package's unit or drop-in, which
/// is the package manager's. Technique: equivalence partitioning over what
/// a removal by the grant would take. Oracle: the grant's contract
/// ([`Rootfs::remove_unit`]) and the tree as it was.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn the_grant_takes_away_the_builder_s_and_a_script_s_links_and_nothing_else() {
    let mut rootfs = Rootfs::new();
    rootfs
        .undergo(
            &[],
            vec![
                (
                    "etc/shadow".to_owned(),
                    Entry::file(b"root:!:1::::::\n".to_vec(), 0o600),
                ),
                (
                    "usr/lib/systemd/system/x.service.d/10-debian.conf".to_owned(),
                    Entry::file(b"[Service]\n".to_vec(), 0o644),
                ),
                (
                    "etc/systemd/system/multi-user.target.wants/x.service".to_owned(),
                    Entry::symlink("/usr/lib/systemd/system/x.service"),
                ),
            ],
        )
        .expect("laid as a package lays it");
    rootfs.recorded();
    let before = rootfs.entries().clone();
    let Err(Error::Unusable { .. }) = rootfs.remove_unit("/etc/shadow", granted()) else {
        panic!("a path outside systemd's directories is taken by the grant");
    };
    for path in [
        "/usr/lib/systemd/system/x.service.d/10-debian.conf",
        "/usr/lib/systemd/system/x.service.d",
    ] {
        let Err(Error::Reserved {
            path: said,
            class: Reserved::Units,
        }) = rootfs.remove_unit(path, granted())
        else {
            panic!("{path}: a package's drop-in is taken by the grant");
        };
        assert_eq!(said, path);
    }
    assert_eq!(rootfs.entries(), &before, "nothing was taken");
    assert_eq!(
        rootfs
            .remove_unit(
                "/etc/systemd/system/multi-user.target.wants/x.service",
                granted()
            )
            .expect("a script's link, taken back"),
        1
    );
}

/// Verifies: REQ-RESOURCE-51. Technique: partition, every body of a patch.
/// Oracle: specification (`atomos_composition::realise`: a patch is what a
/// realisation adds to the tree, each entry at its path with its mode and
/// owner; a link carries no mode or owner of its own).
#[test]
fn a_realisation_s_patch_is_laid_entry_by_entry() {
    use atomos_composition::realise::{Body, Entry as Laid};
    use atomos_composition::resource::Mode;
    use atomos_objects::{NormalPath, TreePath};

    let normal = |text: &str| NormalPath::read(text).expect("a path");
    let mode = |bits| Mode::new(bits).expect("a mode");
    let patch = Patch::new()
        .with(
            normal("/etc/thing.conf"),
            Laid {
                body: Body::File(b"a = 1\n".to_vec()),
                mode: mode(0o640),
                uid: 0,
                gid: 42,
            },
        )
        .and_then(|patch| {
            patch.with(
                normal("/var/lib/thing"),
                Laid {
                    body: Body::Directory,
                    mode: mode(0o750),
                    uid: 7,
                    gid: 7,
                },
            )
        })
        .and_then(|patch| {
            patch.with(
                normal("/etc/thing.link"),
                Laid {
                    body: Body::Link(TreePath::read("/etc/thing.conf").expect("a target")),
                    mode: mode(0o777),
                    uid: 0,
                    gid: 0,
                },
            )
        })
        .expect("one entry a path");
    let mut rootfs = Rootfs::new();
    rootfs.lay(&patch).expect("laid");
    assert_eq!(
        (
            &at(&rootfs, "/etc/thing.conf").content,
            at(&rootfs, "/etc/thing.conf").mode,
            at(&rootfs, "/etc/thing.conf").owner
        ),
        (
            &Content::File(b"a = 1\n".to_vec()),
            0o640,
            Owner::user(0, 42)
        )
    );
    assert_eq!(
        (
            &at(&rootfs, "/var/lib/thing").content,
            at(&rootfs, "/var/lib/thing").mode,
            at(&rootfs, "/var/lib/thing").owner
        ),
        (&Content::Directory, 0o750, Owner::user(7, 7))
    );
    assert_eq!(
        at(&rootfs, "/etc/thing.link").content,
        Content::Symlink("/etc/thing.conf".to_owned())
    );
    // Idempotent: the same patch laid again leaves the same tree.
    let once = rootfs.entries().clone();
    rootfs.lay(&patch).expect("laid again");
    assert_eq!(rootfs.entries(), &once);
    // A path the tree refuses is named.
    let mut blocked = Rootfs::new();
    blocked
        .write("/var/lib", b"no directory", 0o644)
        .expect("a file");
    let error = blocked.lay(&patch).expect_err("refused");
    let said = atomos_error::said(&error);
    assert!(said.contains("/var/lib/thing"), "{said}");
}

// --- the directories the kernel is set by: its realisers' --------------

/// The grant a test of the tree's one way into the directories the kernel
/// is set by lays with, as the system file module holds it.
#[expect(
    clippy::disallowed_methods,
    reason = "the tests of the tree's one way into the directories the kernel is set by lay as \
              the system file module lays (ci/owners.tsv)"
)]
const fn kernel_granted() -> KernelGrant {
    KernelGrant::issue()
}

/// Each directory the kernel is set by at boot, a file in it, and each
/// file a package links into one.
fn in_the_kernel_s_directories() -> Vec<String> {
    KernelDirectory::EVERY
        .into_iter()
        .flat_map(|directory| {
            directory
                .searched()
                .iter()
                .flat_map(|searched| [(*searched).to_owned(), format!("{searched}/99-thing.conf")])
                .chain(
                    directory
                        .linked_in()
                        .iter()
                        .map(|linked| (*linked).to_owned()),
                )
                .collect::<Vec<_>>()
        })
        .collect()
}

/// A patch of one entry, root's, as a realisation hands it over.
fn one_entry(path: &str, body: atomos_composition::realise::Body) -> Patch {
    Patch::new()
        .with(
            atomos_objects::NormalPath::read(path).expect("a path"),
            atomos_composition::realise::Entry {
                body,
                mode: atomos_composition::resource::Mode::new(0o644).expect("a mode"),
                uid: 0,
                gid: 0,
            },
        )
        .expect("one entry")
}

/// Verifies: REQ-RESOURCE-52. Technique: equivalence partitioning over
/// every directory the kernel is set by at boot (the directory itself, a
/// file in it, a file a package links into one), over each writer but the
/// grant's (a write, a link, a put of a file, a link and a hard link, a
/// realisation's patch laid, the removal of what a package laid there) and
/// over what is there already, with the boundaries beside them --
/// `sysctl.dx`, `sysctl.conf.d`, `modulesx`, `modprobe` -- written. Oracle:
/// sysctl.d(5), modules-load.d(5) and modprobe.d(5)'s search paths as
/// `KernelDirectory` lists them: a file or a link there sets the kernel,
/// which decision 0275 holds to the kernel's realisers alone, so the tree
/// refuses it before it changes anything, naming the class.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn every_writer_but_the_grant_refuses_the_directories_the_kernel_is_set_by() {
    use atomos_composition::realise::Body;

    let refused = |rootfs: &mut Rootfs, path: &str, done: Result<(), Error>| {
        let Err(
            error @ Error::Reserved {
                class: Reserved::Kernel,
                ..
            },
        ) = done
        else {
            panic!("{path} is not refused: {done:?}");
        };
        let said = error.to_string();
        assert!(
            said.contains(&format!(
                "{path:?} lies in or above a directory the kernel is set by"
            )) && said.contains("written by the kernel's realisers alone"),
            "{path}: {said}"
        );
        assert!(
            rootfs.changes().is_empty(),
            "{path}: {:?}",
            rootfs.changes()
        );
    };
    for path in in_the_kernel_s_directories() {
        assert_eq!(Reserved::of(&path), Some(Reserved::Kernel), "{path}");
        let mut rootfs = Rootfs::new();
        rootfs.write("/etc/thing", b"x", 0o644).expect("written");
        rootfs.recorded();
        let done = rootfs.write(&path, b"kernel.sysrq = 1\n", 0o644);
        refused(&mut rootfs, &path, done);
        let done = rootfs.link(&path, "/dev/null");
        refused(&mut rootfs, &path, done);
        for entry in [
            Entry::file(b"kernel.sysrq = 1\n".to_vec(), 0o644),
            Entry::symlink("/dev/null"),
            Entry {
                content: Content::HardLink("etc/thing".to_owned()),
                ..Entry::file(Vec::new(), 0o644)
            },
        ] {
            let done = rootfs.put(&path, entry);
            refused(&mut rootfs, &path, done);
        }
        // A patch names `/lib`'s directories as a merged `/usr` holds them.
        let normal = atomos_objects::NormalPath::read(&path).expect("a path");
        let done = rootfs.lay(&one_entry(
            &path,
            Body::File(b"kernel.sysrq = 1\n".to_vec()),
        ));
        refused(&mut rootfs, normal.text(), done);
        // A directory sets nothing: one is made as any other.
        rootfs
            .put(&path, Entry::directory(0o755))
            .expect("a directory");
        assert_eq!(at(&rootfs, &path).content, Content::Directory);
        // But none over what a package laid there, and what it laid is
        // taken away by no writer: a package's file of `sysctl.d` gone
        // undoes what it set.
        let there = Entry::file(b"kernel.pid_max = 4194304\n".to_vec(), 0o644);
        let mut rootfs = Rootfs::new();
        rootfs.restore(&path, there.clone()).expect("laid");
        rootfs.recorded();
        let done = rootfs.put(&path, Entry::directory(0o755));
        refused(&mut rootfs, &path, done);
        let done = rootfs.remove(&path).map(drop);
        refused(&mut rootfs, &path, done);
        assert_eq!(at(&rootfs, &path), &there);
    }
    let mut rootfs = Rootfs::new();
    rootfs
        .restore(
            "/usr/lib/sysctl.d/50-pid-max.conf",
            Entry::file(b"kernel.pid_max = 4194304\n".to_vec(), 0o644),
        )
        .expect("laid");
    let Err(Error::Reserved {
        path,
        class: Reserved::Kernel,
    }) = rootfs.remove("/usr/lib/sysctl.d")
    else {
        panic!("a package's sysctl.d is taken away");
    };
    assert_eq!(path, "/usr/lib/sysctl.d");
    let mut rootfs = Rootfs::new();
    for beside in [
        "/etc/sysctl.dx/thing.conf",
        "/etc/sysctl.conf.d/thing.conf",
        "/etc/modulesx",
        "/usr/lib/modprobe",
    ] {
        assert_eq!(Reserved::of(beside), None, "{beside}");
        rootfs.write(beside, b"x", 0o644).expect("beside them");
        rootfs
            .link(&format!("{beside}.link"), "/dev/null")
            .expect("beside them");
    }
}

/// Verifies: REQ-RESOURCE-52. Technique: partition -- a realiser's file in
/// a directory the kernel is set by laid, and laid again; a patch with a
/// path outside those directories, and one with a directory or a link in
/// them, each beside a file that would be laid. Oracle: decision 0275: the
/// grant lays what the kernel's realisers make, a file at a time, and
/// nothing else, so a patch it refuses is refused whole.
#[test]
fn the_grant_lays_the_kernel_s_files_and_nothing_else() {
    use atomos_composition::realise::Body;
    use atomos_objects::TreePath;

    let file = "/etc/sysctl.d/90-atomos.conf";
    let mut rootfs = Rootfs::new();
    let patch = one_entry(file, Body::File(b"kernel.sysrq = 0\n".to_vec()));
    rootfs.lay_kernel(&patch, kernel_granted()).expect("laid");
    assert_eq!(
        (
            &at(&rootfs, file).content,
            at(&rootfs, file).mode,
            at(&rootfs, file).owner
        ),
        (
            &Content::File(b"kernel.sysrq = 0\n".to_vec()),
            0o644,
            Owner::ROOT
        )
    );
    let once = rootfs.entries().clone();
    rootfs
        .lay_kernel(&patch, kernel_granted())
        .expect("laid again");
    assert_eq!(rootfs.entries(), &once);
    for (outside, body) in [
        ("/etc/thing.conf", Body::File(b"a = 1\n".to_vec())),
        ("/etc/modprobe.d/thing", Body::Directory),
        (
            "/etc/modprobe.d/thing.conf",
            Body::Link(TreePath::read("/dev/null").expect("a target")),
        ),
    ] {
        let patch = one_entry(
            "/etc/sysctl.d/10-first.conf",
            Body::File(b"x = 1\n".to_vec()),
        )
        .with(
            atomos_objects::NormalPath::read(outside).expect("a path"),
            atomos_composition::realise::Entry {
                body,
                mode: atomos_composition::resource::Mode::new(0o755).expect("a mode"),
                uid: 0,
                gid: 0,
            },
        )
        .expect("two entries");
        let mut rootfs = Rootfs::new();
        let Err(Error::Unusable { path, .. }) = rootfs.lay_kernel(&patch, kernel_granted()) else {
            panic!("{outside} is laid by the kernel's grant");
        };
        assert_eq!(path, outside);
        assert!(rootfs.changes().is_empty(), "{outside}");
    }
}

#[test]
fn a_tree_s_record_is_taken_by_the_record_its_custody_began_with_alone() {
    use atomos_modulekit::base::Laid;

    // The record of what was done through a tree is the engine's: a tree
    // gives it no way to take it, a record its custody began with takes it,
    // and a record of another tree, or of an earlier custody, answers
    // nothing -- so that a module handed the tree cannot erase what it did.
    let mut image = Rootfs::new();
    let record = image.recorded();
    image
        .write("/etc/hostname", b"gw\n", 0o644)
        .expect("written");
    let _ = image.read("/etc/motd");
    image.note_built(atomos_modulekit::packages::Built {
        name: "atomos-openzfs".to_owned(),
        version: "1:2.4.5".to_owned(),
        architecture: "amd64".to_owned(),
        sha256: "ab".repeat(32),
        source: "https://example.org/zfs-2.4.5.tar.gz".to_owned(),
    });
    image.note_base(Laid::Debian);

    // Another tree's record, and this tree's own once it began another
    // custody, answer nothing, and take nothing.
    let mut other = Rootfs::new();
    let others = other.recorded();
    assert_eq!(others.take_changes(&mut image), Err(Unrecorded));
    assert_eq!(others.take_built(&mut image), Err(Unrecorded));
    assert_eq!(others.take_looked_at(&mut image), Err(Unrecorded));
    assert_eq!(others.take_implied(&mut image), Err(Unrecorded));
    assert_eq!(others.take_base(&mut image), Err(Unrecorded));
    assert!(image.changes().contains("etc/hostname"), "nothing taken");
    assert_eq!(image.base(), Some(&Laid::Debian), "nothing taken");

    // Its own record takes each part once.
    assert_eq!(
        record
            .take_looked_at(&mut image)
            .expect("in its custody")
            .paths
            .into_iter()
            .collect::<Vec<_>>(),
        ["etc/motd"]
    );
    assert_eq!(
        record.take_built(&mut image).expect("in its custody").len(),
        1
    );
    assert_eq!(record.take_base(&mut image), Ok(Some(Laid::Debian)));
    assert_eq!(record.take_base(&mut image), Ok(None), "taken once");
    assert_eq!(record.take_implied(&mut image), Ok(Vec::new()));
    assert_eq!(
        record
            .take_changes(&mut image)
            .expect("in its custody")
            .into_iter()
            .collect::<Vec<_>>(),
        ["etc", "etc/hostname"]
    );
    assert!(image.by_modules().is_empty(), "forgotten with the changes");
    assert_eq!(
        record.take_changes(&mut image),
        Ok(BTreeSet::new()),
        "and taken once"
    );

    // A custody begun afresh forgets what was recorded, and ends the old.
    image.write("/etc/motd", b"hi\n", 0o644).expect("written");
    let afresh = image.recorded();
    assert!(image.changes().is_empty(), "forgotten");
    assert!(image.built().is_empty(), "forgotten");
    assert_eq!(record.take_changes(&mut image), Err(Unrecorded));
    assert_eq!(afresh.take_changes(&mut image), Ok(BTreeSet::new()));
    assert_eq!(
        Unrecorded.to_string(),
        "rootfs: the tree is not the one this record keeps: it was replaced by another, or its \
         record taken into another's custody"
    );
}

/// Verifies: REQ-RESOURCE-86. Technique: partition over what is at a
/// database's path -- a file of text, nothing, a file that is no text, a
/// directory, a line that is no entry. Oracle: the one reader's contract
/// (roadmap M3.207): the four databases read whole, nothing read as empty,
/// and anything else refused naming the database -- never read as no
/// database at all.
#[test]
fn the_image_s_account_databases_are_read_whole_by_their_one_reader() {
    use atomos_accounts::tables::Unread;
    let mut rootfs = Rootfs::new();
    assert_eq!(
        rootfs.accounts().map(|tables| tables.users().count()),
        Ok(0)
    );
    rootfs
        .write("/etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n", 0o644)
        .expect("written");
    rootfs
        .write("/etc/group", b"root:x:0:\n", 0o644)
        .expect("written");
    let tables = rootfs.accounts().expect("it reads");
    assert_eq!(tables.user("root").map(|entry| entry.uid), Some(0));
    assert_eq!(tables.group("root").map(|entry| entry.gid), Some(0));
    rootfs
        .write("/etc/shadow", &[0xff, b'\n'], 0o640)
        .expect("written");
    assert_eq!(
        rootfs.accounts().map(|_| ()),
        Err(Unread::Text {
            file: "/etc/shadow"
        })
    );
    rootfs.write("/etc/shadow", b"", 0o640).expect("written");
    rootfs
        .directory("/etc/gshadow", 0o755, Owner::ROOT)
        .expect("a directory");
    assert_eq!(
        rootfs.accounts().map(|_| ()),
        Err(Unread::NoFile {
            file: "/etc/gshadow"
        })
    );
    let mut malformed = Rootfs::new();
    malformed
        .write("/etc/passwd", b"root:x:0\n", 0o644)
        .expect("written");
    assert!(matches!(
        malformed.accounts(),
        Err(Unread::Entry {
            file: "/etc/passwd",
            ..
        })
    ));
}
