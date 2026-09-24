// SPDX-License-Identifier: Apache-2.0

//! The handle a module writes the image through.
//!
//! The claim is not that a module would not write outside the image. It is
//! that the type it is handed has no way to express it, which is the same
//! argument §11b makes about the configuration, one level down.

use std::fs;
use std::path::{Path, PathBuf};

use atomos_modulekit::Rootfs;
use atomos_modulekit::rootfs::PathError;

/// A tree of its own per test, so they can run in parallel.
struct Workspace(PathBuf);

impl Workspace {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("atomos-rootfs-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create workspace");
        Self(dir)
    }

    fn rootfs(&self) -> Rootfs {
        Rootfs::new(&self.0)
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_file_lands_inside_the_image_with_its_directories_made() {
    let ws = Workspace::new("write");
    let rootfs = ws.rootfs();
    rootfs
        .write("/etc/systemd/system/thing.service", b"[Unit]\n", 0o644)
        .expect("a writable tree");

    assert_eq!(
        fs::read(ws.0.join("etc/systemd/system/thing.service")).expect("read back"),
        b"[Unit]\n"
    );
    assert_eq!(
        rootfs
            .read("/etc/systemd/system/thing.service")
            .expect("read"),
        b"[Unit]\n"
    );
    assert!(rootfs.exists("/etc/systemd/system/thing.service"));
    assert!(!rootfs.exists("/etc/nothing"));
}

#[test]
fn a_path_that_tries_to_leave_the_image_is_refused() {
    let ws = Workspace::new("escape");
    let rootfs = ws.rootfs();

    for (path, expected) in [
        ("../outside", "absolute"),
        ("etc/relative", "absolute"),
        ("/etc/../../outside", "`..`"),
        ("/../outside", "`..`"),
    ] {
        let Err(error) = rootfs.resolve(path) else {
            panic!("{path} should not resolve");
        };
        assert!(
            error.to_string().contains(expected),
            "for {path} expected {expected:?}, got: {error}"
        );
    }
}

#[test]
fn a_refusal_names_the_path_the_module_wrote() {
    // Not the resolved form. The module can go and fix the one it wrote.
    let ws = Workspace::new("naming");
    let Err(PathError::Unusable { path, .. }) = ws.rootfs().resolve("/etc/../../outside") else {
        panic!("should be refused");
    };
    assert_eq!(path, "/etc/../../outside");
}

#[test]
fn a_path_through_a_symbolic_link_is_refused_and_the_link_is_named() {
    // Following it would let a link the base image shipped decide where a
    // module writes -- /etc/mtab pointing at /proc/self/mounts, say.
    let ws = Workspace::new("link");
    fs::create_dir_all(ws.0.join("etc")).expect("create etc");
    std::os::unix::fs::symlink("/proc/self", ws.0.join("etc/elsewhere")).expect("symlink");

    let Err(PathError::ThroughLink { path, link }) = ws.rootfs().resolve("/etc/elsewhere/mounts")
    else {
        panic!("a path through a link should be refused");
    };
    assert_eq!(path, "/etc/elsewhere/mounts");
    assert_eq!(link, "elsewhere");
}

#[test]
fn writing_onto_a_symbolic_link_is_refused_too() {
    // The last component counts as much as the ones before it: a link at the
    // destination is the classic way to have a write land somewhere else.
    let ws = Workspace::new("link-last");
    fs::create_dir_all(ws.0.join("etc")).expect("create etc");
    std::os::unix::fs::symlink("/etc/shadow", ws.0.join("etc/passwd")).expect("symlink");

    let error = ws
        .rootfs()
        .write("/etc/passwd", b"root:x:0:0\n", 0o644)
        .expect_err("a link at the destination");
    assert!(error.to_string().contains("symbolic link"), "{error}");
}

#[test]
fn the_whole_tree_is_reachable_for_the_packer_and_nobody_else() {
    let ws = Workspace::new("path");
    assert_eq!(ws.rootfs().path(), ws.0);
}

#[test]
fn a_path_that_cannot_be_used_is_not_there_rather_than_answering_twice() {
    // `exists` returning true for a path `write` would refuse would invite a
    // caller to act on a path it may not use.
    let ws = Workspace::new("exists");
    assert!(!ws.rootfs().exists("../outside"));
}

#[test]
fn a_dot_component_names_the_directory_it_is_in_and_is_accepted() {
    // `components` folds it away before the handle sees it, and it means the
    // same path either way. Refusing it would be refusing a spelling.
    let ws = Workspace::new("dot");
    assert_eq!(
        ws.rootfs().resolve("/etc/./thing").expect("a spelling"),
        ws.0.join("etc/thing")
    );
}

#[test]
fn a_file_is_created_with_its_mode_rather_than_given_one_afterwards() {
    // A file that exists for a moment with the wrong permissions is a file
    // something could read in that moment.
    use std::os::unix::fs::PermissionsExt as _;

    let ws = Workspace::new("mode");
    ws.rootfs()
        .write("/etc/shadow-ish", b"secret\n", 0o600)
        .expect("a writable tree");
    let mode = fs::metadata(ws.0.join("etc/shadow-ish"))
        .expect("the file")
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(mode, 0o600);
}

#[test]
fn writing_again_replaces_rather_than_grows() {
    // A second build over the same tree writes the file. Appending would make
    // a build depend on how many times it had run.
    let ws = Workspace::new("again");
    let rootfs = ws.rootfs();
    rootfs.write("/etc/motd", b"first\n", 0o644).expect("write");
    rootfs
        .write("/etc/motd", b"second\n", 0o644)
        .expect("write");
    assert_eq!(rootfs.read("/etc/motd").expect("read"), b"second\n");
}

#[test]
fn a_file_that_is_there_already_gets_the_mode_it_is_asked_for() {
    // Creating with a mode only applies to a file that did not exist; a build
    // that re-runs must still end with the mode it asked for.
    use std::os::unix::fs::PermissionsExt as _;

    let ws = Workspace::new("remode");
    let rootfs = ws.rootfs();
    rootfs.write("/etc/thing", b"a\n", 0o666).expect("write");
    rootfs.write("/etc/thing", b"b\n", 0o600).expect("write");
    let mode = fs::metadata(ws.0.join("etc/thing"))
        .expect("the file")
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(mode, 0o600);
}

#[test]
fn a_link_lands_where_it_was_asked_for_with_its_target_as_written() {
    // The target is not resolved: a link is resolved inside the finished
    // image, where paths mean something different from here.
    let ws = Workspace::new("link-make");
    ws.rootfs()
        .link(
            "/etc/systemd/system/multi-user.target.wants/thing.service",
            "../thing.service",
        )
        .expect("a writable tree");

    let target =
        fs::read_link(ws.0.join("etc/systemd/system/multi-user.target.wants/thing.service"))
            .expect("the link is there");
    assert_eq!(target, Path::new("../thing.service"));
}

#[test]
fn linking_again_replaces_the_link_rather_than_refusing_it() {
    // A second build over the same tree would otherwise be refused for its own
    // output: the link is a symlink, and resolving the last component
    // strictly would say so.
    let ws = Workspace::new("link-twice");
    let rootfs = ws.rootfs();
    rootfs.link("/etc/thing", "../first").expect("first");
    rootfs.link("/etc/thing", "../second").expect("second");
    assert_eq!(
        fs::read_link(ws.0.join("etc/thing")).expect("the link"),
        Path::new("../second")
    );
}

#[test]
fn a_link_still_cannot_be_made_through_a_link() {
    // Only the last component is unresolved. A directory on the way that is a
    // link would still let the base image decide where this lands.
    let ws = Workspace::new("link-through");
    fs::create_dir_all(ws.0.join("etc")).expect("create etc");
    std::os::unix::fs::symlink("/proc/self", ws.0.join("etc/elsewhere")).expect("symlink");

    let error = ws
        .rootfs()
        .link("/etc/elsewhere/thing", "../x")
        .expect_err("through a link");
    assert!(error.to_string().contains("symbolic link"), "{error}");
}

#[test]
fn a_path_that_names_nothing_at_the_end_cannot_be_linked() {
    let ws = Workspace::new("link-noname");
    for path in ["/", "/etc/"] {
        assert!(ws.rootfs().link(path, "x").is_err(), "{path}");
    }
}

#[test]
fn the_image_root_and_a_trailing_slash_are_refused_everywhere() {
    // Both name a directory rather than a thing to put in one, and neither a
    // file nor a link is what the caller meant by them.
    let ws = Workspace::new("shapes");
    let rootfs = ws.rootfs();

    for path in ["/", "/etc/"] {
        assert!(rootfs.resolve(path).is_err(), "resolve {path}");
        assert!(rootfs.write(path, b"x", 0o644).is_err(), "write {path}");
        assert!(rootfs.link(path, "x").is_err(), "link {path}");
    }
    assert!(
        rootfs
            .resolve("/")
            .unwrap_err()
            .to_string()
            .contains("image root"),
        "the message says which of the two it was"
    );
}

#[test]
fn a_relative_path_is_refused_for_a_link_as_well_as_for_a_file() {
    let ws = Workspace::new("relative-link");
    let error = ws.rootfs().link("etc/thing", "x").expect_err("relative");
    assert!(error.to_string().contains("absolute"), "{error}");
}

#[test]
fn a_link_at_the_top_of_the_image_has_the_root_as_its_parent() {
    let ws = Workspace::new("top-link");
    ws.rootfs()
        .link("/bin", "usr/bin")
        .expect("a writable tree");
    assert_eq!(
        fs::read_link(ws.0.join("bin")).expect("the link"),
        Path::new("usr/bin")
    );
}
