// SPDX-License-Identifier: Apache-2.0

//! The tree the configuration came with.
//!
//! The properties that matter are the ones a copy depends on: that what comes
//! back is sorted, that a link is a link rather than what it points at, and
//! that nothing reaches outside the directory the configuration lives in.

use std::fs;
use std::path::Path;

use atomos_modulekit::sources::{
    EXECUTABLE_MODE, Error, FILE_MODE, Need, Source, Sources, directory_mode, file_mode,
};
use atomos_testkit::git_index;
use proptest::collection;
use proptest::prelude::{Just, prop_assert_eq, prop_oneof, proptest};

/// A directory of its own per test, cleaned up afterwards, in a checkout of
/// its own whose index records nothing until the test says what Git
/// records (`git_index::Checkout`).
struct Workspace(git_index::Checkout);

impl Workspace {
    fn new(name: &str) -> Self {
        Self(git_index::Checkout::new(
            Path::new(env!("CARGO_TARGET_TMPDIR")),
            &format!("atomos-sources-{name}-"),
        ))
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    fn file(&self, path: &str, contents: &str, mode: u32) -> &Self {
        use std::os::unix::fs::PermissionsExt as _;
        let target = self.path().join(path);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).expect("create the directories");
        }
        fs::write(&target, contents).expect("write the file");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the fixture file gets its mode right after it is written"
        )]
        fs::set_permissions(&target, fs::Permissions::from_mode(mode)).expect("set the mode");
        self
    }

    fn link(&self, path: &str, target: &str) -> &Self {
        std::os::unix::fs::symlink(target, self.path().join(path)).expect("make the link");
        self
    }

    fn sources(&self) -> Sources {
        Sources::new(self.path())
    }
}

#[test]
fn a_file_comes_back_with_its_contents_and_whether_it_is_executable() {
    let workspace = Workspace::new("file");
    workspace.file("motd", "welcome\n", 0o644);

    assert_eq!(
        workspace.sources().read("motd").expect("a file"),
        Source::File {
            contents: b"welcome\n".to_vec(),
            executable: false,
        }
    );
}

#[test]
fn a_files_mode_in_the_image_is_gits_whatever_the_checkout_made_it() {
    // The same file checked out under umask 002, 022 and 077, and the same
    // script under 002 and 022: one mode in the image each. The group's and
    // the others' bits are the umask of whoever checked the project out, and
    // an image that carried them would differ by who built it (§13).
    // A privilege bit is not carried either: Git cannot record one, and
    // inherited, it would reach the image without being written anywhere.
    let workspace = Workspace::new("umask");
    for (mode, expected) in [
        (0o664, 0o644),
        (0o644, 0o644),
        (0o600, 0o644),
        (0o400, 0o644),
        // Git reads the owner's executable bit alone, and so does this.
        (0o654, 0o644),
        (0o775, 0o755),
        (0o755, 0o755),
        (0o700, 0o755),
        (0o4755, 0o755),
        (0o2775, 0o755),
    ] {
        let name = format!("checked-out-{mode:o}");
        workspace.file(&name, "contents", mode);
        let Source::File { executable, .. } = workspace.sources().read(&name).expect("a file")
        else {
            panic!("{name} is a file");
        };
        assert_eq!(file_mode(executable), expected, "a source at {mode:04o}");
    }

    // A directory has no mode in Git at all.
    let closed = workspace.path().join("closed");
    fs::create_dir(&closed).expect("a directory");
    {
        use std::os::unix::fs::PermissionsExt as _;
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test gives a mode to the directory it just made"
        )]
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).expect("set the mode");
    }
    assert_eq!(
        workspace.sources().read("closed").expect("a directory"),
        Source::Directory
    );
    assert_eq!(directory_mode(None), 0o755, "whatever the source's was");
}

/// Whether `source`, read, is executable as a copy takes it.
fn executable(source: Source) -> bool {
    match source {
        Source::File { executable, .. } => executable,
        other => panic!("{other:?} is no file"),
    }
}

/// Verifies: REQ-PERM-31. Technique: partition. Oracle: specification.
///
/// A file Git records each way against the disk's bit each way, one changed
/// since it was added, and one Git does not record, read alone and in a
/// tree: the bit the index records, whatever the disk says, and the disk's
/// owner bit for a file Git does not record.
#[test]
fn a_file_git_records_is_executable_as_its_index_records_it_whatever_the_disk_says() {
    let workspace = Workspace::new("recorded-bit");
    workspace
        .file("tree/motd", "welcome\n", 0o700)
        .file("tree/hook", "#!/bin/sh\n", 0o600)
        .file("tree/changed", "#!/bin/sh\necho since\n", 0o600)
        .file("tree/loose", "#!/bin/sh\n", 0o700);
    // The index names each path's object by the bytes of its path, none of
    // them the file's content: `changed` is changed since it was added,
    // every one is, and the content is the checkout's all the same.
    git_index::recorded(
        workspace.path(),
        &[
            ("tree/motd", git_index::FILE),
            ("tree/hook", git_index::EXECUTABLE),
            ("tree/changed", git_index::EXECUTABLE),
        ],
    );
    let sources = workspace.sources();
    for (name, wanted) in [
        ("motd", false),
        ("hook", true),
        ("changed", true),
        ("loose", true),
    ] {
        assert_eq!(
            executable(sources.read(&format!("tree/{name}")).expect("a file")),
            wanted,
            "{name}"
        );
    }
    let walked: Vec<(String, bool)> = sources
        .walk("tree", false)
        .expect("the tree")
        .into_iter()
        .map(|(name, source)| (name, executable(source)))
        .collect();
    assert_eq!(
        walked,
        [
            ("changed".to_owned(), true),
            ("hook".to_owned(), true),
            ("loose".to_owned(), true),
            ("motd".to_owned(), false),
        ]
    );
    assert_eq!(
        sources.read("tree/changed").expect("a file"),
        Source::File {
            contents: b"#!/bin/sh\necho since\n".to_vec(),
            executable: true,
        },
        "the checkout's content, the index's bit"
    );
    // A file Git does not record is as its owner's bit on disk says.
    workspace.file("tree/loose", "#!/bin/sh\n", 0o600);
    assert!(!executable(sources.read("tree/loose").expect("a file")));
}

/// The modes a checkout under `umask` gives a file its owner may execute,
/// and one it may not: `0777` and `0666` less the mask.
fn under(umask: u32, owner_executes: bool) -> u32 {
    (if owner_executes { 0o777 } else { 0o666 }) & !umask
}

proptest! {
    // Each case writes a checkout of its own, a few files and an index: a
    // hundred cases keep the test to seconds and still draw every mask
    // against every record many times over.
    #![proptest_config(atomos_testkit::properties::with_cases(100))]

    /// Verifies: REQ-PERM-31. Technique: property, metamorphic. Oracle: specification.
    ///
    /// One project checked out under drawn masks (roadmap M2.8), the owner's
    /// bit on disk drawn, the set Git records drawn: a file Git records is
    /// executable as its index records it, the same under every mask, and
    /// any other as its owner's bit on disk says.
    #[test]
    fn what_a_copy_takes_of_a_recorded_file_is_a_function_of_the_index_alone(
        umask in prop_oneof![Just(0o002_u32), Just(0o022), Just(0o027), Just(0o077)],
        files in collection::vec(
            (
                prop_oneof![Just(None), Just(Some(false)), Just(Some(true))],
                proptest::bool::ANY,
            ),
            1..6,
        ),
    ) {
        let workspace = Workspace::new("recorded-property");
        let mut entries = Vec::new();
        let names: Vec<String> = (0..files.len()).map(|at| format!("file-{at}")).collect();
        for (name, (recorded, owner_executes)) in names.iter().zip(&files) {
            workspace.file(name, "contents", under(umask, *owner_executes));
            if let Some(recorded) = recorded {
                entries.push((
                    name.as_str(),
                    if *recorded { git_index::EXECUTABLE } else { git_index::FILE },
                ));
            }
        }
        git_index::recorded(workspace.path(), &entries);
        let sources = workspace.sources();
        for (name, (recorded, owner_executes)) in names.iter().zip(&files) {
            prop_assert_eq!(
                executable(sources.read(name).expect("a file")),
                recorded.unwrap_or(*owner_executes)
            );
        }
    }
}

#[test]
fn a_declared_mode_reaches_a_directory_as_chmod_x_takes_it() {
    // Every read bit brings its search bit: what the files keep from others
    // the directories keep too, names included, and what may read a file may
    // reach it. A file's privilege bits mean something else on a directory.
    for (declared, directory) in [
        (0o600, 0o700),
        (0o640, 0o750),
        (0o644, 0o755),
        (0o400, 0o500),
        (0o664, 0o775),
        (0o755, 0o755),
        (0o200, 0o200),
        (0o000, 0o000),
        (0o4755, 0o755),
        (0o2750, 0o750),
        (0o1644, 0o755),
    ] {
        assert_eq!(
            directory_mode(Some(declared)),
            directory,
            "declared {declared:04o}"
        );
    }

    // And every one of the 4096 modes there are, class by class: the read and
    // write bits stay, search is there exactly where read or execute was, and
    // nothing above the three classes survives.
    for declared in 0..=0o7777 {
        let directory = directory_mode(Some(declared));
        assert_eq!(directory & !0o777, 0, "declared {declared:04o}");
        for shift in [6, 3, 0] {
            let (had, got) = ((declared >> shift) & 0o7, (directory >> shift) & 0o7);
            assert_eq!(got & 0o6, had & 0o6, "declared {declared:04o}");
            assert_eq!(got & 0o1 != 0, had & 0o5 != 0, "declared {declared:04o}");
        }
    }
}

#[test]
fn the_two_modes_a_file_can_have_are_gits_two() {
    // `100644` and `100755`: the only modes Git records of a file.
    assert_eq!(file_mode(false), FILE_MODE);
    assert_eq!(file_mode(true), EXECUTABLE_MODE);
    assert_eq!((FILE_MODE, EXECUTABLE_MODE), (0o644, 0o755));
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
    assert_eq!(walked[1].1, Source::Directory);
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

/// Verifies: REQ-RESOURCE-84. Technique: partition -- an absolute path
/// to a file that is there.
#[test]
fn an_absolute_source_is_refused_though_the_file_is_there() {
    // A configuration takes no file from the build machine
    // (D-20261224-1424-2): the file being there does not make it the
    // project's.
    let workspace = Workspace::new("absolute");
    workspace.file("certificate.pem", "----- BEGIN", 0o600);

    let path = workspace.path().join("certificate.pem");
    let Err(Error::Unusable { why, .. }) = workspace.sources().read(&path.to_string_lossy()) else {
        panic!("an absolute path is no file of the project");
    };
    assert!(why.contains("build machine"), "{why}");
}

/// Verifies: REQ-RESOURCE-84. Technique: fault-injection -- a directory
/// on the way linked out of the configuration's directory, one linked by
/// an absolute path back into it, one by a relative link climbing out, a
/// tree's root linked out, and a link that stays inside, each read the
/// ways a source is. Oracle: D-20261224-1424-2 -- where the links lead,
/// not the spelling; and one rule for every reader of a project's file,
/// the rule a variable's file is opened by (`RESOLVE_BENEATH`), under
/// which an absolute link leads wherever the computer has that path.
#[test]
fn a_source_whose_links_lead_out_is_refused_and_one_that_stays_is_read() {
    let workspace = Workspace::new("links-out");
    let elsewhere = Workspace::new("links-out-elsewhere");
    elsewhere.file("token", "secret", 0o644);
    workspace.file("real/motd", "hello", 0o644);
    workspace.link("away", &elsewhere.path().to_string_lossy());
    workspace.link("inward", &workspace.path().join("real").to_string_lossy());
    workspace.link("climb", "../links-out-elsewhere");
    workspace.link("alias", "real");
    let sources = workspace.sources();
    let refused = |answer: Result<(), Error>, path: &str| {
        let Err(error @ Error::Outside { .. }) = answer else {
            panic!("{path} leads out of the configuration's directory");
        };
        let said = atomos_error::said(&error);
        assert!(said.contains("leads out"), "{path}: {said}");
    };
    refused(sources.read("away/token").map(|_| ()), "away/token");
    refused(
        sources.read_at_most("away/token", 64).map(|_| ()),
        "away/token",
    );
    refused(sources.walk("away", false).map(|_| ()), "away");
    refused(sources.tree_root("away").map(|_| ()), "away");
    refused(sources.read("inward/motd").map(|_| ()), "inward/motd");
    refused(sources.tree_root("inward").map(|_| ()), "inward");
    refused(sources.walk("inward", false).map(|_| ()), "inward");
    refused(sources.read("climb/token").map(|_| ()), "climb/token");
    assert_eq!(
        sources.read("alias/motd").expect("a file of the project"),
        Source::File {
            contents: b"hello".to_vec(),
            executable: false,
        }
    );
    assert_eq!(
        sources.tree_root("alias").expect("a tree of the project"),
        Source::Directory
    );
    // A link named is read as a link, wherever it points.
    assert!(matches!(
        sources.read("away").expect("a link"),
        Source::Symlink { .. }
    ));
    // A configuration named without a directory is beside the one this
    // runs in, the package's own here.
    assert!(matches!(
        Sources::new("")
            .read("Cargo.toml")
            .expect("the package's manifest"),
        Source::File { .. }
    ));
}

#[test]
fn a_file_that_is_not_there_says_which_path_the_configuration_wrote() {
    let workspace = Workspace::new("missing");
    let Err(error) = workspace.sources().read("./motd") else {
        panic!("there is no such file");
    };
    assert!(
        error.to_string().contains("./motd"),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-PERM-31. Technique: partition. Oracle: specification.
///
/// A tree that is not there, whose place is looked for before what Git
/// records of its entries: refused, by the path the configuration wrote.
#[test]
fn a_tree_that_is_not_there_says_which_path_the_configuration_wrote() {
    let workspace = Workspace::new("missing-tree");
    let Err(error) = workspace.sources().walk("site", false) else {
        panic!("there is no such tree");
    };
    assert!(
        matches!(&error, Error::Io { path, .. } if path == "site"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn where_the_configuration_is_is_something_a_message_can_say() {
    let workspace = Workspace::new("root");
    assert_eq!(workspace.sources().root(), workspace.path());
}

#[test]
fn something_the_build_cannot_look_at_is_an_error_rather_than_an_empty_copy() {
    // What a copy cannot see becomes a missing file or an empty directory in
    // the image, and nothing afterwards says why.
    use std::os::unix::fs::PermissionsExt as _;

    let workspace = Workspace::new("unreadable");
    workspace.file("site/secret", "contents", 0o000);
    let closed = workspace.path().join("shut/inside");
    fs::create_dir_all(&closed).expect("create the directory");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the directory it just made"
    )]
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).expect("close it");

    let Err(error) = workspace.sources().read("site/secret") else {
        panic!("a file nothing may read is not a file the build can copy");
    };
    assert!(
        error.to_string().contains("site/secret"),
        "{}",
        atomos_error::said(&error)
    );

    let Err(error) = workspace.sources().walk("site", false) else {
        panic!("a tree with a file nothing may read is not one the build can copy");
    };
    assert!(
        error.to_string().contains("site/secret"),
        "{}",
        atomos_error::said(&error)
    );

    let Err(error) = workspace.sources().walk("shut", false) else {
        panic!("a directory nothing may list is not a tree the build can copy");
    };
    // The directory that could not be listed, not only the tree it is in.
    assert!(
        error.to_string().contains("shut/inside"),
        "{}",
        atomos_error::said(&error)
    );

    // Put it back, or the workspace cannot be cleaned up.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own directory again for cleanup"
    )]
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
        .path()
        .join("site")
        .join(std::ffi::OsStr::from_bytes(b"caf\xe9"));
    fs::write(&odd, "a menu").expect("a file");
    let Err(error) = workspace.sources().walk("site", false) else {
        panic!("a name that is not text should be refused");
    };
    // Quoted, so the backslash of the escaped byte is doubled.
    assert!(
        error.to_string().contains(r"site/caf\\xe9"),
        "{}",
        atomos_error::said(&error)
    );
    fs::remove_file(&odd).expect("removed");

    // And a link whose target is not text.
    std::os::unix::fs::symlink(
        std::ffi::OsStr::from_bytes(b"caf\xe9"),
        workspace.path().join("site/menu"),
    )
    .expect("a link");
    let Err(error) = workspace.sources().walk("site", false) else {
        panic!("a link whose target is not text should be refused");
    };
    assert!(
        error.to_string().contains("site/menu"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("not UTF-8"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_trees_top_is_the_directory_it_leads_to_and_nothing_else() {
    // Through a link, the directory at the end of it; a file, or nothing, is
    // not a tree.
    let workspace = Workspace::new("tree-root");
    workspace.file("releases/42/index.html", "home", 0o644);
    std::os::unix::fs::symlink("releases/42", workspace.path().join("site")).expect("a link");
    let sources = workspace.sources();

    assert_eq!(
        sources.tree_root("site").expect("a directory"),
        Source::Directory
    );
    let Err(error) = sources.tree_root("releases/42/index.html") else {
        panic!("a file is not a tree");
    };
    assert!(
        error.to_string().contains("not one"),
        "{}",
        atomos_error::said(&error)
    );
    let Err(error) = sources.tree_root("nowhere") else {
        panic!("nothing is not a tree");
    };
    assert!(
        error.to_string().contains("nowhere"),
        "{}",
        atomos_error::said(&error)
    );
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
    let directory = fs::File::open(workspace.path()).expect("open the workspace");
    let socket = format!(
        "/proc/self/fd/{}/listening",
        std::os::fd::AsRawFd::as_raw_fd(&directory)
    );
    let _listener = std::os::unix::net::UnixListener::bind(&socket).expect("a socket");

    let Err(error) = workspace.sources().read("listening") else {
        panic!("a socket is not something a copy can carry");
    };
    assert!(
        error.to_string().contains("cannot carry"),
        "{}",
        atomos_error::said(&error)
    );
}

/// Boundary value analysis of a bounded read, the oracle the file's own
/// length: a file of exactly the bound comes back whole, one byte more is
/// refused by its size -- before it is read, so that a sparse file of a
/// tebibyte, which no memory holds, is refused at once -- and a file that
/// holds more than its length says, as the kernel's own files do, is
/// refused by what was read, one byte past the bound. A directory, a link
/// and a missing file answer as an unbounded read does.
#[test]
fn a_bounded_read_refuses_a_larger_file_before_reading_it() {
    let workspace = Workspace::new("bounded");
    workspace.file("ten", "0123456789", 0o644);
    workspace.file("eleven", "0123456789a", 0o644);
    fs::create_dir(workspace.path().join("folder")).expect("create the directory");
    workspace.link("to-ten", "ten");
    let huge = workspace.path().join("huge");
    fs::File::create(&huge)
        .expect("create the file")
        .set_len(1 << 40)
        .expect("a sparse tebibyte");
    let sources = workspace.sources();
    assert_eq!(
        sources.read_at_most("ten", 10).expect("a file"),
        Source::File {
            contents: b"0123456789".to_vec(),
            executable: false,
        }
    );
    for (path, size) in [("eleven", 11), ("huge", 1 << 40)] {
        let Err(Error::Larger {
            size: said, most, ..
        }) = sources.read_at_most(path, 10)
        else {
            panic!("{path} is larger than 10 bytes");
        };
        assert_eq!((said, most), (size, 10), "{path}");
    }
    // A file of the kernel's says it holds nought bytes, and holds more.
    let Err(error) = Sources::new("/proc/self").read_at_most("status", 10) else {
        panic!("the process's status is larger than 10 bytes");
    };
    assert_eq!(
        error.to_string(),
        "\"status\" holds 11 bytes or more, where 10 are taken at most"
    );
    assert_eq!(
        sources.read_at_most("folder", 10).ok(),
        Some(Source::Directory)
    );
    assert!(matches!(
        sources.read_at_most("to-ten", 10),
        Ok(Source::Symlink { .. })
    ));
    assert!(matches!(
        sources.read_at_most("missing", 10),
        Err(Error::Io { .. })
    ));
}

/// The path `result` refuses as no source its step declared.
fn undeclared_path<T: std::fmt::Debug>(result: Result<T, Error>) -> String {
    match result {
        Err(Error::Undeclared { path }) => path,
        other => panic!("refused as undeclared: {other:?}"),
    }
}

#[test]
fn a_step_reads_what_it_declared_and_nothing_else() {
    // What a step reads is what its key was derived over (§13): handed the
    // sources as far as it declared them, a step reads each declared file
    // and tree, and every other read -- another file, a tree read as a
    // file, a tree with another dot-file answer -- is refused by its path.
    let workspace = Workspace::new("declared");
    workspace.file("motd", "welcome\n", 0o644);
    workspace.file("issue", "atomos\n", 0o644);
    workspace.file("site/index.html", "page", 0o644);
    workspace.file("site/.htaccess", "rules", 0o644);
    let whole = workspace.sources();
    let step = whole.declared(&[Need::file("motd"), Need::tree("site", false)]);

    assert_eq!(
        step.read("motd").expect("declared"),
        whole.read("motd").expect("there")
    );
    assert_eq!(
        step.read_at_most("motd", 64).expect("declared"),
        whole.read("motd").expect("there")
    );
    assert_eq!(step.tree_root("site").expect("declared"), Source::Directory);
    assert_eq!(
        step.walk("site", false).expect("declared"),
        whole.walk("site", false).expect("there")
    );
    assert_eq!(undeclared_path(step.read("issue")), "issue");
    assert_eq!(undeclared_path(step.read_at_most("issue", 64)), "issue");
    assert_eq!(undeclared_path(step.read("site")), "site");
    assert_eq!(undeclared_path(step.walk("site", true)), "site");
    assert_eq!(undeclared_path(step.tree_root("motd")), "motd");
    assert_eq!(
        Error::Undeclared {
            path: "issue".to_owned()
        }
        .to_string(),
        "\"issue\" is no source this step declared it reads: what a step reads goes into its \
         key, so that a changed file changes the step (§13), and a step reads only what it \
         names as a Need"
    );

    // A view of a view never widens: what the first left out stays out.
    let narrower = step.declared(&[Need::file("motd"), Need::file("issue")]);
    assert!(narrower.read("motd").is_ok());
    assert_eq!(undeclared_path(narrower.read("issue")), "issue");
    assert_eq!(undeclared_path(narrower.walk("site", false)), "site");
}
