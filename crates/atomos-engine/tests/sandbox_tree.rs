// SPDX-License-Identifier: Apache-2.0

//! The two ends of the sandbox's boundary, without a sandbox.
//!
//! Writing the image out and reading a tree back are ordinary filesystem work,
//! and they are where an image can quietly lose something — a mode, a link, an
//! attribute, the second name of a file. Those are testable as themselves, and
//! this is where they are tested; what needs a namespace is the ownership, and
//! that has a test of its own that builds one.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;

use atomos_engine::sandbox::{
    Belongs, Manifest, Staged, materialise, read_upper, stage, sync, take_ownership,
};
use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};

/// A directory read back as an overlay's upper layer with nothing below it:
/// every entry in it is what it holds.
fn read_back(root: &std::path::Path) -> std::io::Result<Rootfs> {
    read_upper(root, &root.with_extension("nothing-below")).map(|changes| changes.kept)
}

/// Whoever is running this, which is the only owner a test can ask for
/// without a namespace.
fn us() -> Owner {
    Owner::user(running_uid(), running_gid())
}

fn running_uid() -> u32 {
    std::fs::metadata("/proc/self")
        .map(|m| {
            use std::os::unix::fs::MetadataExt as _;
            m.uid()
        })
        .expect("this process has an owner")
}

fn running_gid() -> u32 {
    std::fs::metadata("/proc/self")
        .map(|m| {
            use std::os::unix::fs::MetadataExt as _;
            m.gid()
        })
        .expect("this process has a group")
}

/// An image with one of everything a tree can hold.
///
/// Everything in it belongs to whoever is running the test, because giving a
/// file to `root` is the one thing this cannot do without a namespace — and
/// that is what the sandbox test is for. What is checked here is everything
/// else: modes, links, second names, attributes.
fn one_of_everything() -> Rootfs {
    let mut image = Rootfs::new();
    // Made rather than implied, because a directory the image did not describe
    // belongs to root, and root is the one owner this test cannot ask for.
    for directory in ["/etc", "/usr", "/usr/bin"] {
        image.directory(directory, 0o755, us()).expect("made");
    }
    image
        .put("/etc/hostname", Entry::file("gw01\n", 0o644).owned_by(us()))
        .expect("written");
    image
        .put(
            "/etc/shadow",
            Entry::file("root:!:::::::\n", 0o640).owned_by(us()),
        )
        .expect("written");
    image
        .put(
            "/usr/bin/thing",
            Entry::file("ELF", 0o755)
                .with_xattr("user.atomos", [1, 2, 3])
                .owned_by(us()),
        )
        .expect("written");
    for (path, content) in [
        ("/bin", Content::Symlink("usr/bin".to_owned())),
        (
            "/usr/bin/other",
            Content::HardLink("usr/bin/thing".to_owned()),
        ),
    ] {
        image
            .put(
                path,
                Entry {
                    content,
                    mode: 0o755,
                    owner: us(),
                    xattrs: BTreeMap::new(),
                },
            )
            .expect("written");
    }
    image
}

// --- out ---------------------------------------------------------------

#[test]
fn what_goes_in_carries_only_the_attributes_that_come_back_out() {
    // None on a link, where the attribute would be set through the link on
    // whatever it names before the root is changed, and none of the build
    // machine's namespaces: what goes in is what a step hands back, so a step
    // that runs the sandbox changes no attribute by running it.
    let workspace = common::directory("attributes");
    let mut tree = one_of_everything();
    tree.put(
        "/usr/bin/labelled",
        Entry::file("ELF", 0o755)
            .with_xattr("trusted.overlay.opaque", *b"y")
            .with_xattr("user.atomos", [1])
            .owned_by(us()),
    )
    .expect("written");
    tree.put(
        "/usr/bin/pointer",
        Entry {
            content: Content::Symlink("/etc/shadow".to_owned()),
            mode: 0o777,
            owner: us(),
            xattrs: [("user.atomos".to_owned(), vec![1])].into(),
        },
    )
    .expect("written");
    let manifest = materialise(&tree, &workspace.path().join("root")).expect("written out");
    let attributes = |path: &str| {
        manifest
            .entries
            .iter()
            .find(|belongs| belongs.path == path)
            .unwrap_or_else(|| panic!("{path} is in the manifest"))
            .xattrs
            .keys()
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(attributes("usr/bin/labelled"), ["user.atomos"]);
    assert_eq!(attributes("usr/bin/pointer"), Vec::<String>::new());
}

#[test]
fn everything_in_the_image_lands_on_disk_the_way_it_was_described() {
    let workspace = common::directory("out");
    let manifest =
        materialise(&one_of_everything(), &workspace.path().join("root")).expect("written out");

    let root = workspace.path().join("root");
    assert_eq!(
        fs::read(root.join("etc/hostname")).expect("read"),
        b"gw01\n"
    );
    // No mode yet: the modes are set inside, after the owner, from the
    // manifest -- once, and after anything that would clear a bit.
    assert_eq!(
        fs::read_link(root.join("bin")).expect("the link"),
        PathBuf::from("usr/bin")
    );

    assert_eq!(
        fs::metadata(root.join("usr/bin/other"))
            .expect("the link")
            .ino(),
        fs::metadata(root.join("usr/bin/thing"))
            .expect("the file")
            .ino(),
        "a hard link is the same file under another name"
    );

    // What a build running unprivileged could not apply is what the manifest
    // is for, and it carries one line per path.
    assert_eq!(manifest.entries.len(), one_of_everything().entries().len());
    let binary = manifest
        .entries
        .iter()
        .find(|belongs| belongs.path == "usr/bin/thing")
        .expect("the binary is in the manifest");
    assert_eq!(binary.xattrs["user.atomos"], vec![1, 2, 3]);
    assert_eq!(
        binary.mode,
        Some(0o755),
        "and its mode, which the builder does not set on what it writes"
    );
}

#[test]
fn a_directory_the_image_keeps_read_only_still_gets_what_is_in_it() {
    // Its mode is set after the owner, inside, once everything is written:
    // set while writing, it refused the files that go in it.
    use std::os::unix::fs::PermissionsExt as _;
    let workspace = common::directory("read-only");
    let mut tree = one_of_everything();
    tree.put("/opt", Entry::directory(0o755).owned_by(us()))
        .expect("a directory");
    tree.put("/opt/sealed", Entry::directory(0o555).owned_by(us()))
        .expect("a directory");
    tree.put(
        "/opt/sealed/inside",
        Entry::file("kept\n", 0o444).owned_by(us()),
    )
    .expect("a file in it");
    let manifest = materialise(&tree, &workspace.path().join("root")).expect("written out");
    take_ownership(&workspace.path().join("root"), &manifest).expect("applied");

    let read = read_back(&workspace.path().join("root"));
    // Writable again, so the workspace can be taken away.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens the tree it wrote out, for cleanup"
    )]
    let _ = fs::set_permissions(
        workspace.path().join("root").join("opt/sealed"),
        fs::Permissions::from_mode(0o755),
    );
    let read = read.expect("read back");
    assert_eq!(read.entry("/opt/sealed").expect("there").mode, 0o555);
    assert_eq!(read.read("/opt/sealed/inside").expect("read"), b"kept\n");
}

#[test]
fn writing_the_same_image_out_twice_is_writing_it_out() {
    // A second run over a work directory that is still there is a run, not a
    // failure -- the links are the part that would refuse.
    let workspace = common::directory("twice");
    materialise(&one_of_everything(), &workspace.path().join("root")).expect("once");
    materialise(&one_of_everything(), &workspace.path().join("root")).expect("again");
    assert_eq!(
        fs::read_link(workspace.path().join("root").join("bin")).expect("the link"),
        PathBuf::from("usr/bin")
    );
}

// --- back --------------------------------------------------------------

#[test]
fn what_is_on_disk_comes_back_as_the_image_it_was() {
    let workspace = common::directory("back");
    let manifest =
        materialise(&one_of_everything(), &workspace.path().join("root")).expect("written out");
    take_ownership(&workspace.path().join("root"), &manifest).expect("applied");

    let read = read_back(&workspace.path().join("root")).expect("read back");

    assert_eq!(read.read("/etc/hostname").expect("read"), b"gw01\n");
    assert_eq!(read.entry("/etc/hostname").expect("there").mode, 0o644);
    assert_eq!(read.entry("/usr/bin/thing").expect("there").mode, 0o755);
    assert_eq!(read.entry("/etc/shadow").expect("there").owner, us());
    assert_eq!(
        read.entry("/bin").expect("there").content,
        Content::Symlink("usr/bin".to_owned())
    );
    assert_eq!(
        read.entry("/usr/bin/other").expect("there").xattrs["user.atomos"],
        vec![1, 2, 3],
        "an attribute a binary carries survives the round trip"
    );
    // Two names for one file come back as a file and a second name, and which
    // is which is decided by path order rather than by what the filesystem
    // happened to hand over first (§13): `other` sorts before `thing`.
    assert_eq!(
        read.entry("/usr/bin/other").expect("there").content,
        Content::File(b"ELF".to_vec())
    );
    assert_eq!(
        read.entry("/usr/bin/thing").expect("there").content,
        Content::HardLink("usr/bin/other".to_owned())
    );
}

#[test]
fn two_names_in_two_directories_are_decided_by_path_order_too() {
    // The walk goes directory by directory; which name is the file is still
    // the first in path order, so that the second name never points at
    // something that sorts after it.
    let workspace = common::directory("links-apart");
    let root = workspace.path().join("root");
    fs::create_dir_all(root.join("a")).expect("a directory");
    fs::create_dir_all(root.join("z")).expect("another");
    fs::write(root.join("z/file"), b"ELF").expect("written");
    atomos_testkit::links::hard(root.join("z/file"), root.join("a/link")).expect("a second name");

    let read = read_back(&root).expect("read back");
    assert_eq!(
        read.entry("/a/link").expect("there").content,
        Content::File(b"ELF".to_vec())
    );
    assert_eq!(
        read.entry("/z/file").expect("there").content,
        Content::HardLink("a/link".to_owned())
    );
}

#[test]
fn what_an_image_cannot_carry_is_refused_by_name_rather_than_read() {
    // A socket here; a pipe would be the same, and reading one as a file
    // would wait for a writer that never comes.
    let workspace = common::directory("socket");
    let root = workspace.path().join("root");
    fs::create_dir_all(root.join("run")).expect("a directory");
    // Bound through the directory's descriptor: a socket's address holds 107
    // bytes, and the workspace's path is as long as TMPDIR makes it.
    let run = fs::File::open(root.join("run")).expect("the directory");
    let _listening = std::os::unix::net::UnixListener::bind(format!(
        "/proc/self/fd/{}/a.sock",
        std::os::fd::AsRawFd::as_raw_fd(&run)
    ))
    .expect("a socket");

    let error = read_back(&root).expect_err("refused");
    assert!(
        error.to_string().contains("/run/a.sock"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_name_that_is_not_text_is_refused_rather_than_made_into_another_one() {
    // Made into text by replacing what is not, two such names would have
    // become one, and one of the two files would have been lost.
    use std::os::unix::ffi::OsStrExt as _;
    let named = common::directory("bytes");
    let root = named.path().join("root");
    fs::create_dir_all(root.join("srv")).expect("a directory");
    fs::write(
        root.join("srv")
            .join(std::ffi::OsStr::from_bytes(b"caf\xe9")),
        "x",
    )
    .expect("a file");
    let error = read_back(&root).expect_err("refused");
    assert!(
        error.to_string().contains("/srv holds a name"),
        "{}",
        atomos_error::said(&error)
    );

    let linked = common::directory("link-bytes");
    let root = linked.path().join("root");
    fs::create_dir_all(&root).expect("a directory");
    std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(b"caf\xe9"), root.join("to"))
        .expect("a link");
    let error = read_back(&root).expect_err("refused");
    assert!(
        error.to_string().contains("/to holds a link to"),
        "{}",
        atomos_error::said(&error)
    );
}

// --- the manifest ------------------------------------------------------

#[test]
fn a_manifest_survives_being_written_down() {
    let workspace = common::directory("manifest");
    let manifest =
        materialise(&one_of_everything(), &workspace.path().join("root")).expect("written out");

    let bytes = manifest.written();
    assert_eq!(Manifest::read(&bytes).expect("read back"), manifest);
}

#[test]
fn a_manifest_that_stops_in_the_middle_is_refused() {
    // Nothing but this program writes one, so a short one means the two halves
    // of a build disagreeing about their own format -- which is worth saying
    // rather than reading half an image's ownership.
    let workspace = common::directory("short");
    let bytes = materialise(&one_of_everything(), &workspace.path().join("root"))
        .expect("written out")
        .written();

    // A prefix that happens to end exactly on an entry boundary is a manifest
    // with fewer entries rather than a failure, so what is checked is the one
    // that cannot be: a byte short of the end.
    assert!(Manifest::read(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn a_path_that_cannot_be_written_out_is_named() {
    // A tree is a hundred thousand paths; "Not a directory" alone does not say
    // which of them the sandbox could not write.
    let workspace = common::directory("named");
    fs::create_dir_all(workspace.path().join("root")).expect("a root");
    fs::write(
        workspace.path().join("root").join("etc"),
        b"not a directory",
    )
    .expect("in the way");

    let error = materialise(&one_of_everything(), &workspace.path().join("root"))
        .expect_err("etc is in the way");
    assert!(
        error.to_string().starts_with("/etc"),
        "{}",
        atomos_error::said(&error)
    );

    // And reading one back that cannot be read says which, the same way.
    let unreadable = workspace.path().join("back");
    fs::create_dir_all(unreadable.join("shut")).expect("a directory");
    {
        use std::os::unix::fs::PermissionsExt as _;
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes the directory it just made"
        )]
        fs::set_permissions(unreadable.join("shut"), fs::Permissions::from_mode(0o000))
            .expect("closed");
    }
    let error = read_back(&unreadable).expect_err("shut cannot be listed");
    {
        use std::os::unix::fs::PermissionsExt as _;
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens its own directory again for cleanup"
        )]
        fs::set_permissions(unreadable.join("shut"), fs::Permissions::from_mode(0o755))
            .expect("open again");
    }
    assert!(
        error.to_string().starts_with("/shut"),
        "{}",
        atomos_error::said(&error)
    );
}

// --- the tree kept from one run to the next (Q-117) ---------------------

/// What a tree means, whichever of a file's names it calls the file: per
/// path, what is there -- a file's contents, owner, mode and attributes, read
/// through a hard link -- and which names are one file.
fn meaning(tree: &Rootfs) -> BTreeMap<String, String> {
    let entries = tree.entries();
    let mut names: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (path, entry) in entries {
        if let Content::HardLink(file) = &entry.content {
            names.entry(file.as_str()).or_default().push(path);
        }
    }
    entries
        .iter()
        .map(|(path, entry)| {
            let (at, file) = match &entry.content {
                Content::HardLink(file) => (file.as_str(), &entries[file]),
                _ => (path.as_str(), entry),
            };
            let described = match &file.content {
                Content::File(contents) => {
                    let mut one: Vec<&str> = names.get(at).cloned().unwrap_or_default();
                    one.push(at);
                    one.sort_unstable();
                    format!(
                        "file {:?} {:o} {:?} {:?}, named {one:?}",
                        String::from_utf8_lossy(contents),
                        file.mode,
                        file.owner,
                        file.xattrs
                    )
                }
                Content::Directory => {
                    format!(
                        "directory {:o} {:?} {:?}",
                        file.mode, file.owner, file.xattrs
                    )
                }
                Content::Symlink(to) => format!("link to {to} {:?}", file.owner),
                Content::HardLink(to) => format!("a link to a link to {to}"),
            };
            (path.clone(), described)
        })
        .collect()
}

/// The image, and more: a package's directory and a configuration directory
/// for the programs to replace.
fn more() -> Rootfs {
    let mut tree = one_of_everything();
    for directory in [
        "/var",
        "/var/lib",
        "/var/lib/pkg",
        "/var/lib/pkg/b",
        "/etc/conf.d",
    ] {
        tree.directory(directory, 0o755, us()).expect("made");
    }
    for (path, contents) in [
        ("/var/lib/pkg/a", "a"),
        ("/var/lib/pkg/b/c", "c"),
        ("/etc/conf.d/x", "x"),
    ] {
        tree.put(path, Entry::file(contents, 0o644).owned_by(us()))
            .expect("written");
    }
    tree
}

/// A file in a directory of its own making, as a program in the sandbox
/// leaves one.
fn left(path: &std::path::Path, contents: &str) {
    fs::create_dir_all(path.parent().expect("a parent")).expect("a directory");
    fs::write(path, contents).expect("written");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn what_modules_changed_between_two_runs_brings_the_tree_on_disk_up_to_date() {
    let workspace = common::directory("sync");
    let base = workspace.path().join("root");
    let mut tree = more();
    let manifest = materialise(&tree, &base).expect("written out");
    take_ownership(&base, &manifest).expect("applied");
    let mark = tree.mark();

    // What modules do between two runs: a file rewritten with another mode,
    // one taken away, a directory's mode, new directories and a file in
    // them, the file with two names rewritten -- which both names then show
    // -- a third name for it, a link pointed elsewhere, a directory taken away
    // and a file where it was.
    tree.put("/etc/hostname", Entry::file("gw02\n", 0o600).owned_by(us()))
        .expect("written");
    tree.remove("/etc/shadow").expect("removed");
    tree.directory("/srv", 0o750, us()).expect("made");
    tree.directory("/srv/new", 0o755, us()).expect("made");
    tree.put("/srv/new/file", Entry::file("new", 0o644).owned_by(us()))
        .expect("written");
    tree.put(
        "/usr/bin/thing",
        Entry::file("ELF2", 0o755)
            .with_xattr("user.atomos", [4])
            .owned_by(us()),
    )
    .expect("written");
    tree.put(
        "/usr/bin/third",
        Entry {
            content: Content::HardLink("usr/bin/thing".to_owned()),
            mode: 0o755,
            owner: us(),
            xattrs: BTreeMap::new(),
        },
    )
    .expect("linked");
    // Restored rather than linked: a link is root's, which this cannot give.
    tree.restore(
        "/bin",
        Entry {
            content: Content::Symlink("usr/sbin".to_owned()),
            mode: 0o777,
            owner: us(),
            xattrs: BTreeMap::new(),
        },
    )
    .expect("linked");
    tree.remove("/var/lib/pkg/b").expect("removed");
    tree.put(
        "/var/lib/pkg/b",
        Entry::file("a file now", 0o644).owned_by(us()),
    )
    .expect("written");
    tree.put("/etc", Entry::directory(0o750).owned_by(us()))
        .expect("a mode");

    let changed = tree.since(mark).expect("the same tree");
    let staged = workspace.path().join("staged");
    let (manifest, record) = stage(&tree, &changed, &staged).expect("staged");
    let record = Staged::read(&record.written()).expect("written down and read again");
    sync(&base, &staged, &manifest, &record).expect("brought up to date");

    assert!(!staged.exists(), "nothing staged is left beside the tree");
    let on_disk = read_back(&base).expect("read back");
    assert_eq!(
        on_disk.read("/usr/bin/other").expect("a second name"),
        b"ELF2",
        "a file's other name shows what it was rewritten to"
    );
    assert_eq!(meaning(&on_disk), meaning(&tree));
}

/// An access control list naming this test's group, as a program sets one:
/// the kernel keeps it, the image's filesystem cannot (Q-305). Version 2,
/// then the owner, the group, the group named, the mask and the others.
fn given_an_acl(path: &std::path::Path) {
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, permissions, id) in [
        (0x01u16, 6u16, u32::MAX),
        (0x04, 4, u32::MAX),
        (0x08, 4, running_gid()),
        (0x10, 4, u32::MAX),
        (0x20, 4, u32::MAX),
    ] {
        acl.extend(tag.to_le_bytes());
        acl.extend(permissions.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test gives an access control list to its own file"
    )]
    atomos_syscall::fs::lsetxattr(path, "system.posix_acl_access", &acl)
        .expect("an access control list");
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: a test lays or puts back its own tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn what_the_programs_changed_is_read_off_the_upper_layer_and_reaches_the_tree_as_they_saw_it() {
    use std::os::unix::fs::PermissionsExt as _;
    let workspace = common::directory("programs");
    let base = workspace.path().join("root");
    let tree = more();
    let manifest = materialise(&tree, &base).expect("written out");
    take_ownership(&base, &manifest).expect("applied");

    // An upper layer, as overlayfs leaves one: what was written, copied up
    // with the directories above it; a whiteout for what was taken away; an
    // opaque directory for one taken away and made again; and its marks.
    let upper = workspace.path().join("upper");
    left(&upper.join("etc/hostname"), "gw02\n");
    atomos_syscall::fs::lsetxattr(upper.join("etc/hostname"), "user.overlay.origin", b"a mark")
        .expect("a mark");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        upper.join("etc/shadow"),
        atomos_syscall::fs::FileType::CharacterDevice,
        atomos_syscall::fs::Mode::empty(),
        0,
    )
    .expect("a whiteout");
    left(&upper.join("etc/conf.d"), "a file where a directory was");
    // The file with two names, changed through one of them: copied up alone.
    left(&upper.join("usr/bin/thing"), "ELF2");
    fs::set_permissions(upper.join("usr"), fs::Permissions::from_mode(0o750)).expect("a mode");
    atomos_syscall::fs::lsetxattr(upper.join("usr"), "user.overlay.impure", b"y").expect("a mark");
    // A directory made again: everything below the old one hidden.
    fs::create_dir_all(upper.join("var/lib/pkg/b")).expect("a directory");
    atomos_syscall::fs::lsetxattr(upper.join("var/lib/pkg"), "user.overlay.opaque", b"y")
        .expect("opaque");
    left(&upper.join("var/lib/pkg/new"), "new");
    // Two names the programs gave one new file, and an access control list
    // a program set on it.
    left(&upper.join("srv/a"), "linked");
    atomos_testkit::links::hard(upper.join("srv/a"), upper.join("srv/b")).expect("a second name");
    given_an_acl(&upper.join("srv/a"));
    std::os::unix::fs::symlink("usr/sbin", upper.join("bin")).expect("a link");
    // Whatever made the directories in this test made them with the
    // builder's umask; the image's are 0755 unless said otherwise.
    for directory in [
        "etc",
        "usr/bin",
        "var",
        "var/lib",
        "var/lib/pkg",
        "var/lib/pkg/b",
        "srv",
    ] {
        fs::set_permissions(upper.join(directory), fs::Permissions::from_mode(0o755))
            .expect("a mode");
    }

    let changes = read_upper(&upper, &base).expect("read back");
    assert_eq!(
        changes.gone,
        ["etc/shadow", "var/lib/pkg/a", "var/lib/pkg/b/c"],
        "a whiteout, and what the opaque directory hides -- below one both have too"
    );
    assert!(
        changes.kept.entries().values().all(|entry| entry
            .xattrs
            .keys()
            .all(|name| !name.starts_with("user.overlay.") && !name.starts_with("system."))),
        "overlayfs's marks are not the image's, nor is an access control list"
    );

    // The image undergoes what came back; the tree on disk is brought up to
    // date from the image, as for what modules change (Q-308: the upper
    // layer is on a tmpfs, gone with the run, which no file is moved from).
    let mut expected = Rootfs::seeded(tree.entries().clone()).expect("the same tree");
    let before = expected.mark();
    expected
        .undergo(
            &changes.gone,
            changes.kept.entries().clone().into_iter().collect(),
        )
        .expect("a tree");
    let differences = expected.since(before).expect("the same tree");
    let staged = workspace.path().join("staged");
    let (manifest, record) = stage(&expected, &differences, &staged).expect("staged");
    sync(&base, &staged, &manifest, &record).expect("brought up to date");

    let on_disk = read_back(&base).expect("read back");
    assert_eq!(meaning(&on_disk), meaning(&expected));
    assert_eq!(
        on_disk.read("/usr/bin/other").expect("the other name"),
        b"ELF",
        "the name nobody changed kept what the file held"
    );
    assert!(!on_disk.exists("/etc/conf.d/x"));
    let carries =
        |path: &str, name: &str| atomos_syscall::fs::lgetxattr(base.join(path), name).is_ok();
    assert!(
        !carries("etc/hostname", "user.overlay.origin"),
        "and the marks stayed with the overlay"
    );
    assert!(
        !carries("srv/a", "system.posix_acl_access"),
        "and the access control list too: the next run's programs see the image"
    );
}

/// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: a test lays or puts back its own tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_set_id_file_a_program_left_is_read_back_and_reaches_the_tree_without_its_bits() {
    use std::os::unix::fs::PermissionsExt as _;
    let workspace = common::directory("set-id");
    let base = workspace.path().join("root");
    let tree = more();
    let manifest = materialise(&tree, &base).expect("written out");
    take_ownership(&base, &manifest).expect("applied");
    // What a maintainer script made set-user-ID, and a directory it made
    // set-group-ID, which hands down its group and raises nothing.
    let upper = workspace.path().join("upper");
    left(&upper.join("usr/bin/elevated"), "ELF");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test gives a mode to the file it just wrote"
    )]
    fs::set_permissions(
        upper.join("usr/bin/elevated"),
        fs::Permissions::from_mode(0o4755),
    )
    .expect("the owner may set it");
    fs::create_dir_all(upper.join("var/mail")).expect("a directory");
    for (directory, mode) in [
        ("usr", 0o755),
        ("usr/bin", 0o755),
        ("var", 0o755),
        ("var/mail", 0o2775),
    ] {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test gives modes to the directories it just made"
        )]
        fs::set_permissions(upper.join(directory), fs::Permissions::from_mode(mode))
            .expect("a mode");
    }

    let changes = read_upper(&upper, &base).expect("read back");
    let mode = |path: &str| changes.kept.entry(path).map(|entry| entry.mode);
    assert_eq!(mode("/usr/bin/elevated"), Some(0o755), "not read back");
    assert_eq!(mode("/var/mail"), Some(0o2775), "a directory's is");
    // The tree on disk brought up to date from the image, as for what
    // modules change (the upper layer is on a tmpfs, gone with the run).
    let mut image = Rootfs::seeded(tree.entries().clone()).expect("the same tree");
    let before = image.mark();
    image
        .undergo(
            &changes.gone,
            changes.kept.entries().clone().into_iter().collect(),
        )
        .expect("a tree");
    let differences = image.since(before).expect("the same tree");
    let staged = workspace.path().join("staged");
    let (manifest, record) = stage(&image, &differences, &staged).expect("staged");
    sync(&base, &staged, &manifest, &record).expect("brought up to date");
    let on_disk = |path: &str| {
        fs::symlink_metadata(base.join(path))
            .expect("brought up to date")
            .permissions()
            .mode()
            & 0o7777
    };
    assert_eq!(
        on_disk("usr/bin/elevated"),
        0o755,
        "nor on disk: the next run's programs see the image"
    );
    assert_eq!(on_disk("var/mail"), 0o2775);
}

#[test]
fn an_opaque_directory_hides_what_was_below_whatever_was_there() {
    use std::os::unix::fs::PermissionsExt as _;
    let workspace = common::directory("opaque");
    let (upper, lower) = (
        workspace.path().join("upper"),
        workspace.path().join("lower"),
    );
    let opaque = |path: &std::path::Path| {
        fs::create_dir_all(path).expect("a directory");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test marks the directory it just made"
        )]
        atomos_syscall::fs::lsetxattr(path, "user.overlay.opaque", b"y").expect("opaque");
    };
    // Below: a directory whose contents are files and directories, a file
    // where the programs made a directory, nothing where they made another.
    left(&lower.join("d/file-then-dir"), "a file");
    left(&lower.join("d/dir-then-file/inner"), "inner");
    left(&lower.join("d/dir-then-dir/inner"), "inner");
    left(&lower.join("d/gone/inner"), "inner");
    left(&lower.join("was-a-file"), "a file");
    // Above: the directory made again, holding a directory where a file was,
    // a file where a directory was, and a directory where a directory was.
    opaque(&upper.join("d"));
    fs::create_dir(upper.join("d/file-then-dir")).expect("a directory");
    fs::write(upper.join("d/dir-then-file"), "a file").expect("a file");
    fs::create_dir(upper.join("d/dir-then-dir")).expect("a directory");
    opaque(&upper.join("was-a-file"));
    opaque(&upper.join("never-was"));

    let changes = read_upper(&upper, &lower).expect("read back");
    assert_eq!(
        changes.gone,
        ["d/dir-then-dir/inner", "d/gone"],
        "only what the upper layer has nothing of, all the way down"
    );

    // What cannot be read is said, by the path it was at: the lower layer's
    // directory, and the upper layer's, each in turn.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test shuts its own layer to provoke a refusal"
    )]
    fs::set_permissions(lower.join("d"), fs::Permissions::from_mode(0o000)).expect("shut");
    let error = read_upper(&upper, &lower).expect_err("refused");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own layer again for cleanup"
    )]
    fs::set_permissions(lower.join("d"), fs::Permissions::from_mode(0o755)).expect("open");
    assert!(
        error.to_string().starts_with("/d:"),
        "{}",
        atomos_error::said(&error)
    );

    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test shuts its own layer to provoke a refusal"
    )]
    fs::set_permissions(upper.join("d"), fs::Permissions::from_mode(0o600)).expect("shut");
    let error = read_upper(&upper, &lower).expect_err("refused");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own layer again for cleanup"
    )]
    fs::set_permissions(upper.join("d"), fs::Permissions::from_mode(0o755)).expect("open");
    assert!(
        error.to_string().starts_with("/d"),
        "{}",
        atomos_error::said(&error)
    );

    // And a lower layer that cannot even be looked at, rather than taken for
    // one that has nothing.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test shuts its own layer to provoke a refusal"
    )]
    fs::set_permissions(&lower, fs::Permissions::from_mode(0o600)).expect("shut");
    let error = read_upper(&upper, &lower).expect_err("refused");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own layer again for cleanup"
    )]
    fs::set_permissions(&lower, fs::Permissions::from_mode(0o755)).expect("open");
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::PermissionDenied,
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_directory_marked_otherwise_than_opaque_hides_nothing() {
    // Overlayfs marks a directory that holds whiteouts with `x` (Linux 6.7):
    // laid over the one below, not replacing it.
    let workspace = common::directory("not-opaque");
    let (upper, lower) = (
        workspace.path().join("upper"),
        workspace.path().join("lower"),
    );
    left(&lower.join("d/kept"), "below");
    fs::create_dir_all(upper.join("d")).expect("a directory");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test marks the directory it just made"
    )]
    atomos_syscall::fs::lsetxattr(upper.join("d"), "user.overlay.opaque", b"x").expect("marked");
    let changes = read_upper(&upper, &lower).expect("read back");
    assert!(changes.gone.is_empty(), "{:?}", changes.gone);
}

#[test]
fn a_link_below_an_opaque_directory_hides_nothing_it_points_at() {
    // The lower layer is read by a process that does not stand in the tree:
    // a link there to a directory outside is not followed, and hides nothing.
    let workspace = common::directory("opaque-link");
    let (upper, lower) = (
        workspace.path().join("upper"),
        workspace.path().join("lower"),
    );
    let outside = workspace.path().join("outside");
    left(&outside.join("precious"), "stays");
    fs::create_dir_all(&lower).expect("a directory");
    std::os::unix::fs::symlink(&outside, lower.join("run")).expect("a link out");
    fs::create_dir_all(upper.join("run")).expect("a directory");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test marks the directory it just made"
    )]
    atomos_syscall::fs::lsetxattr(upper.join("run"), "user.overlay.opaque", b"y").expect("opaque");
    let changes = read_upper(&upper, &lower).expect("read back");
    assert!(changes.gone.is_empty(), "{:?}", changes.gone);
}

// --- the fuzz targets' seeds ---------------------------------------------

/// One entry of a manifest, of a path, an owner, a mode or none, and
/// attributes.
fn belonging(path: &str, owner: Owner, mode: Option<u32>, xattrs: &[(&str, &[u8])]) -> Belongs {
    Belongs {
        path: path.to_owned(),
        owner,
        mode,
        xattrs: xattrs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.to_vec()))
            .collect(),
    }
}

/// The seeds of the fuzz targets `read_sandbox_ownership` and
/// `read_sandbox_staged` (`fuzz/corpus/<target>`), each written by the
/// sandbox's own writer -- [`Manifest::written`] and [`Staged::written`] --
/// and held byte for byte to what it writes now: `ATOMOS_BLESS=1 cargo test
/// -p atomos-engine --test sandbox_tree the_fuzz_targets` writes them again,
/// so that a change of either form names the seeds to write. Of each: a
/// typical one, the edges -- a link without a mode, attributes of an empty
/// and a binary value, a record of nothing -- and one cut short, which is
/// refused while the others read as what wrote them.
#[test]
fn the_fuzz_targets_seeds_are_written_by_the_sandbox_s_own_writers() {
    let corpus = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus");
    let root = Owner::ROOT;
    let tree = Manifest {
        entries: vec![
            belonging("etc", root, Some(0o755), &[]),
            belonging("etc/hostname", root, Some(0o644), &[]),
            belonging("etc/shadow", Owner::user(0, 42), Some(0o640), &[]),
            belonging("usr/bin/sh", root, None, &[]),
            belonging(
                "usr/bin/thing",
                Owner::user(1000, 1000),
                Some(0o755),
                &[("user.atomos", &[1, 2, 3])],
            ),
        ],
    };
    let attributes = Manifest {
        entries: vec![belonging(
            "srv/mail",
            Owner::user(8, 8),
            Some(0o2775),
            &[
                ("user.empty", b""),
                ("user.mime_type", b"text/plain"),
                ("user.raw", &[0, 0xff]),
            ],
        )],
    };
    let link = Manifest {
        entries: vec![belonging("bin", root, None, &[])],
    };
    let written = tree.written();
    for (name, manifest) in [
        ("seed-tree", &tree),
        ("seed-attributes", &attributes),
        ("seed-link", &link),
    ] {
        let bytes = manifest.written();
        atomos_testkit::golden::held(corpus.join("read_sandbox_ownership").join(name), &bytes);
        assert_eq!(
            Manifest::read(&bytes).ok().as_ref(),
            Some(manifest),
            "{name}"
        );
    }
    let cut = &written[..written.len() - 5];
    atomos_testkit::golden::held(corpus.join("read_sandbox_ownership/seed-cut"), cut);
    assert!(Manifest::read(cut).is_err(), "cut in its last entry");

    let record = Staged {
        gone: vec!["etc/old".to_owned(), "usr/share/doc/old".to_owned()],
        links: vec![
            ("usr/bin/view".to_owned(), "usr/bin/vim".to_owned()),
            ("usr/bin/vi".to_owned(), "usr/bin/vim".to_owned()),
        ],
    };
    let links = Staged {
        gone: Vec::new(),
        links: vec![("usr/bin/python".to_owned(), "usr/bin/python3".to_owned())],
    };
    let nothing = Staged::default();
    let written = record.written();
    for (name, staged) in [
        ("seed-record", &record),
        ("seed-links", &links),
        ("seed-nothing", &nothing),
    ] {
        let bytes = staged.written();
        atomos_testkit::golden::held(corpus.join("read_sandbox_staged").join(name), &bytes);
        assert_eq!(Staged::read(&bytes).ok().as_ref(), Some(staged), "{name}");
    }
    let cut = &written[..written.len() - 1];
    atomos_testkit::golden::held(corpus.join("read_sandbox_staged/seed-cut"), cut);
    assert!(Staged::read(cut).is_err(), "cut in its last link");
}
