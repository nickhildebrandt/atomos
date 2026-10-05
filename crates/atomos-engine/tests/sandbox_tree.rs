// SPDX-License-Identifier: Apache-2.0

//! The two ends of the sandbox's boundary, without a sandbox.
//!
//! Writing the image out and reading a tree back are ordinary filesystem work,
//! and they are where an image can quietly lose something — a mode, a link, an
//! attribute, the second name of a file. Those are testable as themselves, and
//! this is where they are tested; what needs a namespace is the ownership, and
//! that has a test of its own that builds one.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;

use atomos_engine::sandbox::{Manifest, collect, materialise, take_ownership};
use atomos_modulekit::Rootfs;
use atomos_modulekit::rootfs::{Content, Entry, Owner};

/// A directory of its own per test.
struct Workspace(PathBuf);

impl Workspace {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "atomos-sandbox-tree-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        Self(dir)
    }

    fn root(&self) -> PathBuf {
        self.0.join("root")
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Whoever is running this, which is the only owner a test can ask for
/// without a namespace.
fn us() -> Owner {
    Owner::user(rustix_uid(), rustix_gid())
}

fn rustix_uid() -> u32 {
    std::fs::metadata("/proc/self")
        .map(|m| {
            use std::os::unix::fs::MetadataExt as _;
            m.uid()
        })
        .expect("this process has an owner")
}

fn rustix_gid() -> u32 {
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
fn image() -> Rootfs {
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
    let workspace = Workspace::new("attributes");
    let mut tree = image();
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
    let manifest = materialise(&tree, &workspace.root()).expect("written out");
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
    let workspace = Workspace::new("out");
    let manifest = materialise(&image(), &workspace.root()).expect("written out");

    let root = workspace.root();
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
    assert_eq!(manifest.entries.len(), image().entries().len());
    let binary = manifest
        .entries
        .iter()
        .find(|belongs| belongs.path == "usr/bin/thing")
        .expect("the binary is in the manifest");
    assert_eq!(binary.xattrs["user.atomos"], vec![1, 2, 3]);
    assert_eq!(
        binary.mode,
        Some(0o755),
        "and its mode, because giving a file away takes the setuid bit with it"
    );
}

#[test]
fn a_directory_the_image_keeps_read_only_still_gets_what_is_in_it() {
    // Its mode is set after the owner, inside, once everything is written:
    // set while writing, it refused the files that go in it.
    use std::os::unix::fs::PermissionsExt as _;
    let workspace = Workspace::new("read-only");
    let mut tree = image();
    tree.put("/opt", Entry::directory(0o755).owned_by(us()))
        .expect("a directory");
    tree.put("/opt/sealed", Entry::directory(0o555).owned_by(us()))
        .expect("a directory");
    tree.put(
        "/opt/sealed/inside",
        Entry::file("kept\n", 0o444).owned_by(us()),
    )
    .expect("a file in it");
    let manifest = materialise(&tree, &workspace.root()).expect("written out");
    take_ownership(&workspace.root(), &manifest).expect("applied");

    let read = collect(&workspace.root(), &[]);
    // Writable again, so the workspace can be taken away.
    let _ = fs::set_permissions(
        workspace.root().join("opt/sealed"),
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
    let workspace = Workspace::new("twice");
    materialise(&image(), &workspace.root()).expect("once");
    materialise(&image(), &workspace.root()).expect("again");
    assert_eq!(
        fs::read_link(workspace.root().join("bin")).expect("the link"),
        PathBuf::from("usr/bin")
    );
}

// --- back --------------------------------------------------------------

#[test]
fn what_is_on_disk_comes_back_as_the_image_it_was() {
    let workspace = Workspace::new("back");
    let manifest = materialise(&image(), &workspace.root()).expect("written out");
    take_ownership(&workspace.root(), &manifest).expect("applied");

    let read = collect(&workspace.root(), &[]).expect("read back");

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
    let workspace = Workspace::new("links-apart");
    let root = workspace.root();
    fs::create_dir_all(root.join("a")).expect("a directory");
    fs::create_dir_all(root.join("z")).expect("another");
    fs::write(root.join("z/file"), b"ELF").expect("written");
    fs::hard_link(root.join("z/file"), root.join("a/link")).expect("a second name");

    let read = collect(&root, &[]).expect("read back");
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
    let workspace = Workspace::new("socket");
    let root = workspace.root();
    fs::create_dir_all(root.join("run")).expect("a directory");
    let _listening =
        std::os::unix::net::UnixListener::bind(root.join("run/a.sock")).expect("a socket");

    let error = collect(&root, &[]).expect_err("refused");
    assert!(error.to_string().contains("/run/a.sock"), "{error}");
}

#[test]
fn a_name_that_is_not_text_is_refused_rather_than_made_into_another_one() {
    // Made into text by replacing what is not, two such names would have
    // become one, and one of the two files would have been lost.
    use std::os::unix::ffi::OsStrExt as _;
    let named = Workspace::new("bytes");
    let root = named.root();
    fs::create_dir_all(root.join("srv")).expect("a directory");
    fs::write(
        root.join("srv")
            .join(std::ffi::OsStr::from_bytes(b"caf\xe9")),
        "x",
    )
    .expect("a file");
    let error = collect(&root, &[]).expect_err("refused");
    assert!(error.to_string().contains("/srv holds a name"), "{error}");

    let linked = Workspace::new("link-bytes");
    let root = linked.root();
    fs::create_dir_all(&root).expect("a directory");
    std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(b"caf\xe9"), root.join("to"))
        .expect("a link");
    let error = collect(&root, &[]).expect_err("refused");
    assert!(error.to_string().contains("/to holds a link to"), "{error}");
}

#[test]
fn what_was_mounted_into_the_tree_is_not_part_of_it() {
    let workspace = Workspace::new("skip");
    materialise(&image(), &workspace.root()).expect("written out");
    fs::create_dir_all(workspace.root().join("proc/self")).expect("a mount point");
    fs::write(workspace.root().join("proc/self/status"), b"x").expect("something in it");

    let read = collect(&workspace.root(), &["proc"]).expect("read back");
    assert!(
        read.exists("/proc"),
        "the mount point stays: a root filesystem needs somewhere to mount it"
    );
    assert!(
        !read.exists("/proc/self/status"),
        "and what was in it belonged to the machine the build ran on"
    );
    assert!(read.exists("/etc/hostname"), "and the rest is still there");
}

// --- the manifest ------------------------------------------------------

#[test]
fn a_manifest_survives_being_written_down() {
    let workspace = Workspace::new("manifest");
    let manifest = materialise(&image(), &workspace.root()).expect("written out");

    let bytes = manifest.encode();
    assert_eq!(Manifest::decode(&bytes).expect("read back"), manifest);
}

#[test]
fn a_manifest_that_stops_in_the_middle_is_refused() {
    // Nothing but this program writes one, so a short one means the two halves
    // of a build disagreeing about their own format -- which is worth saying
    // rather than reading half an image's ownership.
    let workspace = Workspace::new("short");
    let bytes = materialise(&image(), &workspace.root())
        .expect("written out")
        .encode();

    // A prefix that happens to end exactly on an entry boundary is a manifest
    // with fewer entries rather than a failure, so what is checked is the one
    // that cannot be: a byte short of the end.
    assert!(Manifest::decode(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn a_path_that_cannot_be_written_out_is_named() {
    // A tree is a hundred thousand paths; "Not a directory" alone does not say
    // which of them the sandbox could not write.
    let workspace = Workspace::new("named");
    fs::create_dir_all(workspace.root()).expect("a root");
    fs::write(workspace.root().join("etc"), b"not a directory").expect("in the way");

    let error = materialise(&image(), &workspace.root()).expect_err("etc is in the way");
    assert!(error.to_string().starts_with("/etc"), "{error}");

    // And reading one back that cannot be read says which, the same way.
    let unreadable = workspace.0.join("back");
    fs::create_dir_all(unreadable.join("shut")).expect("a directory");
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(unreadable.join("shut"), fs::Permissions::from_mode(0o000))
            .expect("closed");
    }
    let error = collect(&unreadable, &[]).expect_err("shut cannot be listed");
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(unreadable.join("shut"), fs::Permissions::from_mode(0o755))
            .expect("open again");
    }
    assert!(error.to_string().starts_with("/shut"), "{error}");
}
