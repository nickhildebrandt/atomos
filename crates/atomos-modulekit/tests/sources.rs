// SPDX-License-Identifier: Apache-2.0

//! The tree the configuration came with.
//!
//! The properties that matter are the ones a copy depends on: that what comes
//! back is sorted, that a link is a link rather than what it points at, and
//! that nothing reaches outside the directory the configuration lives in.

use std::fs;
use std::path::PathBuf;

use atomos_modulekit::Sources;
use atomos_modulekit::sources::{Error, Source};

/// A directory of its own per test, cleaned up afterwards.
struct Workspace(PathBuf);

impl Workspace {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "atomos-sources-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create the workspace");
        Self(dir)
    }

    fn file(&self, path: &str, contents: &str, mode: u32) -> &Self {
        use std::os::unix::fs::PermissionsExt as _;
        let target = self.0.join(path);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).expect("create the directories");
        }
        fs::write(&target, contents).expect("write the file");
        fs::set_permissions(&target, fs::Permissions::from_mode(mode)).expect("set the mode");
        self
    }

    fn link(&self, path: &str, target: &str) -> &Self {
        std::os::unix::fs::symlink(target, self.0.join(path)).expect("make the link");
        self
    }

    fn sources(&self) -> Sources {
        Sources::new(&self.0)
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_file_comes_back_with_its_contents_and_its_mode() {
    let workspace = Workspace::new("file");
    workspace.file("motd", "welcome\n", 0o644);

    assert_eq!(
        workspace.sources().read("motd").expect("a file"),
        Source::File {
            contents: b"welcome\n".to_vec(),
            mode: 0o644,
        }
    );
}

#[test]
fn a_link_comes_back_as_a_link_rather_than_what_it_points_at() {
    // Following one would let a tree pull in whatever it points at, which is
    // the class of surprise `..` is refused for.
    let workspace = Workspace::new("link");
    workspace.file("real", "contents\n", 0o644);
    workspace.link("pointer", "real");

    assert_eq!(
        workspace.sources().read("pointer").expect("a link"),
        Source::Symlink {
            target: "real".to_owned()
        }
    );
}

#[test]
fn a_tree_comes_back_sorted_with_its_directories_in_it() {
    // Sorted, because which file a build writes first must not depend on the
    // order a filesystem happened to hand them over (§13). Directories are in
    // the answer because an empty directory in the source is an empty
    // directory in the image.
    let workspace = Workspace::new("tree");
    workspace.file("site/z.html", "z", 0o644);
    workspace.file("site/a.html", "a", 0o644);
    workspace.file("site/assets/style.css", "css", 0o644);

    let walked = workspace.sources().walk("site", false).expect("a tree");
    let names: Vec<&str> = walked.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["a.html", "assets", "assets/style.css", "z.html"]);
    assert!(matches!(walked[1].1, Source::Directory { .. }));
}

#[test]
fn dot_files_come_along_only_when_they_were_asked_for() {
    // Both answers are wrong often enough that neither can be the quiet one:
    // dropping an .htaccess and shipping a .git directory are the two halves
    // of the same mistake.
    let workspace = Workspace::new("dots");
    workspace.file("site/index.html", "page", 0o644);
    workspace.file("site/.htaccess", "rules", 0o644);
    workspace.file("site/.git/config", "repository", 0o644);

    let without = workspace.sources().walk("site", false).expect("a tree");
    assert_eq!(
        without
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        ["index.html"]
    );

    let with = workspace.sources().walk("site", true).expect("a tree");
    assert_eq!(
        with.iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        [".git", ".git/config", ".htaccess", "index.html"]
    );
}

#[test]
fn a_source_that_climbs_out_of_the_configurations_directory_is_refused() {
    // A `..` makes the build depend on where the configuration happened to be
    // checked out.
    let workspace = Workspace::new("escape");
    let sources = workspace.sources();

    for path in ["../outside", "site/../../outside", ""] {
        let Err(Error::Unusable { .. }) = sources.read(path) else {
            panic!("{path:?} should be refused");
        };
    }
}

#[test]
fn an_absolute_source_is_read_where_it_says() {
    // A certificate in /etc/ssl is a real case, and the schema allows it.
    let workspace = Workspace::new("absolute");
    workspace.file("certificate.pem", "----- BEGIN", 0o600);

    let elsewhere = Sources::new("/nonexistent");
    let path = workspace.0.join("certificate.pem");
    let read = elsewhere
        .read(&path.to_string_lossy())
        .expect("an absolute path does not depend on the root");
    assert_eq!(
        read,
        Source::File {
            contents: b"----- BEGIN".to_vec(),
            mode: 0o600,
        }
    );
}

#[test]
fn a_file_that_is_not_there_says_which_path_the_configuration_wrote() {
    let workspace = Workspace::new("missing");
    let Err(error) = workspace.sources().read("./motd") else {
        panic!("there is no such file");
    };
    assert!(error.to_string().contains("./motd"), "{error}");
}

#[test]
fn where_the_configuration_is_is_something_a_message_can_say() {
    let workspace = Workspace::new("root");
    assert_eq!(workspace.sources().root(), workspace.0);
}

#[test]
fn something_the_build_cannot_look_at_is_an_error_rather_than_an_empty_copy() {
    // What a copy cannot see becomes a missing file or an empty directory in
    // the image, and nothing afterwards says why.
    use std::os::unix::fs::PermissionsExt as _;

    let workspace = Workspace::new("unreadable");
    workspace.file("site/secret", "contents", 0o000);
    let closed = workspace.0.join("shut/inside");
    fs::create_dir_all(&closed).expect("create the directory");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).expect("close it");

    let Err(error) = workspace.sources().read("site/secret") else {
        panic!("a file nothing may read is not a file the build can copy");
    };
    assert!(error.to_string().contains("site/secret"), "{error}");

    let Err(error) = workspace.sources().walk("site", false) else {
        panic!("a tree with a file nothing may read is not one the build can copy");
    };
    assert!(error.to_string().contains("site/secret"), "{error}");

    let Err(error) = workspace.sources().walk("shut", false) else {
        panic!("a directory nothing may list is not a tree the build can copy");
    };
    // The directory that could not be listed, not only the tree it is in.
    assert!(error.to_string().contains("shut/inside"), "{error}");

    // Put it back, or the workspace cannot be cleaned up.
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).expect("open it again");
}

#[test]
fn a_name_that_is_not_text_is_refused_rather_than_changed() {
    // Read as text, `caf\xe9` would become `caf\u{FFFD}` in the image -- and
    // so would every other name that differs only there.
    use std::os::unix::ffi::OsStrExt as _;

    let workspace = Workspace::new("not-text");
    workspace.file("site/index.html", "home", 0o644);
    let odd = workspace
        .0
        .join("site")
        .join(std::ffi::OsStr::from_bytes(b"caf\xe9"));
    fs::write(&odd, "a menu").expect("a file");
    let Err(error) = workspace.sources().walk("site", false) else {
        panic!("a name that is not text should be refused");
    };
    // Quoted, so the backslash of the escaped byte is doubled.
    assert!(error.to_string().contains(r"site/caf\\xe9"), "{error}");
    fs::remove_file(&odd).expect("removed");

    // And a link whose target is not text.
    std::os::unix::fs::symlink(
        std::ffi::OsStr::from_bytes(b"caf\xe9"),
        workspace.0.join("site/menu"),
    )
    .expect("a link");
    let Err(error) = workspace.sources().walk("site", false) else {
        panic!("a link whose target is not text should be refused");
    };
    assert!(error.to_string().contains("site/menu"), "{error}");
    assert!(error.to_string().contains("not UTF-8"), "{error}");
}

#[test]
fn a_trees_top_is_the_directory_it_leads_to_and_nothing_else() {
    // Through a link, the directory at the end of it; a file, or nothing, is
    // not a tree.
    let workspace = Workspace::new("tree-root");
    workspace.file("releases/42/index.html", "home", 0o644);
    std::os::unix::fs::symlink("releases/42", workspace.0.join("site")).expect("a link");
    let sources = workspace.sources();

    // Its permissions, as the copy's top directory takes them: not its type.
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(
            workspace.0.join("releases/42"),
            fs::Permissions::from_mode(0o750),
        )
        .expect("set the mode");
    }
    assert!(matches!(
        sources.tree_root("site").expect("a directory"),
        Source::Directory { mode: 0o750 }
    ));
    let Err(error) = sources.tree_root("releases/42/index.html") else {
        panic!("a file is not a tree");
    };
    assert!(error.to_string().contains("not one"), "{error}");
    let Err(error) = sources.tree_root("nowhere") else {
        panic!("nothing is not a tree");
    };
    assert!(error.to_string().contains("nowhere"), "{error}");
}

#[test]
fn something_a_copy_cannot_carry_is_refused_by_name() {
    // A socket, a named pipe or a device node. The image cannot describe one,
    // so a copy that skipped it would be an image quietly missing something.
    let workspace = Workspace::new("socket");
    // Bound through the workspace's open directory, as its path may be
    // longer than a socket's address holds (108 bytes): under cargo-mutants'
    // copy of the tree, TMPDIR is deep in it. Through /proc the address is
    // short wherever the workspace lies.
    let directory = fs::File::open(&workspace.0).expect("open the workspace");
    let socket = format!(
        "/proc/self/fd/{}/listening",
        std::os::fd::AsRawFd::as_raw_fd(&directory)
    );
    let _listener = std::os::unix::net::UnixListener::bind(&socket).expect("a socket");

    let Err(error) = workspace.sources().read("listening") else {
        panic!("a socket is not something a copy can carry");
    };
    assert!(error.to_string().contains("cannot carry"), "{error}");
}
