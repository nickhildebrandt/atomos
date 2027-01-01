// SPDX-License-Identifier: Apache-2.0

//! The tests of the tests' store: its key, its entries written, taken and
//! refused, its two units' requests over pairs of sockets, and the run that
//! asks; in a file of their own for their length.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_output::Output;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::{prop_assert_eq, prop_assert_ne};
use proptest::proptest;

use super::{
    ACCOUNT, ASKED_AT, Answer, Asking, BUILDING, Build, Builder, CRATES_IO, Command, Crates, Error,
    Executable, Key, Machine, Part, Places, Provision, RECORD, Record, Request, SUMS, Served,
    TAKEN, Untook, Waited, executables, forget, key, laid, mark, provided, publishing, serve, take,
    unchanged, waited, writable, written,
};
use crate::release::programs::RELEASE;
use crate::release::sums::Digest;

/// The checkout's list of tools.
const TOOLS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/tools.tsv");

/// The checkout's setup of a host, which writes the store's units.
const HOST_SETUP: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/host-setup.sh");

/// A key of `part`, every other part as a machine of the test's states it.
fn a_key(part: Part) -> Key {
    Key {
        part,
        tree: "4b825dc642cb6eb9a060e54bf8d69288fbee4904".to_owned(),
        stated: vec![
            ("ATOMOS_COMMIT".to_owned(), "0123abc".to_owned()),
            ("ATOMOS_COMMIT_DATE".to_owned(), "2026-12-31".to_owned()),
            ("ATOMOS_TOOLCHAIN".to_owned(), "1.101.0 fedcba98".to_owned()),
        ],
        compiler: vec![
            "rustc 1.101.0".to_owned(),
            "commit-hash: fedcba98".to_owned(),
        ],
        cargo: "cargo 1.101.0".to_owned(),
        crates: super::CRATES_IO.to_owned(),
        sysroot: vec![("openzfs.pin".to_owned(), "ab".repeat(32))],
        tools: vec![
            ("gcc:amd64".to_owned(), "4:14.2.0-1".to_owned()),
            ("graphviz".to_owned(), "absent".to_owned()),
        ],
    }
}

/// Programs a build of the test's laid into `target`: each `(profile,
/// name, bytes)`, as cargo's messages name them, compiled anew.
fn built(target: &Path, programs: &[(&str, &str, &[u8])]) -> Vec<Executable> {
    programs
        .iter()
        .map(|(profile, name, bytes)| {
            let path = target.join(profile).join(name);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(&path, bytes).expect("written");
            Executable { path, fresh: false }
        })
        .collect()
}

/// What a build of the test's into `target` built: the checkout above it,
/// no tool of the release's.
fn at(target: &Path) -> Build<'_> {
    Build {
        checkout: target.parent().expect("the checkout the target is in"),
        target,
        tools: &[],
    }
}

/// A store at `store` holding the entry of `key`, of the programs given,
/// as its unit writes it, read-only.
fn stored(store: &Path, key: &Key, programs: &[(&str, &str, &[u8])]) -> Digest {
    let target = store.with_extension("target");
    let executables = built(&target, programs);
    let into = store.join(key.name());
    std::fs::create_dir_all(&into).expect("the entry's directory");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's store, made as the store's account makes it"
    )]
    std::fs::set_permissions(store, std::fs::Permissions::from_mode(0o755)).expect("its mode");
    let digest = written(key, &executables, &at(&target), &into).expect("written");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's entry, made read-only as the store's unit makes it"
    )]
    std::fs::set_permissions(&into, std::fs::Permissions::from_mode(0o555)).expect("read-only");
    digest
}

/// The programs of the test's entries.
const PROGRAMS: [(&str, &str, &[u8]); 3] = [
    ("release", "atomos", b"the command line"),
    ("release", "atomos-init", b"the first process"),
    ("release-compositor", "atomos-compositor", b"the compositor"),
];

/// A directory's entry made writable again, so that a test may change a
/// file of it as nobody but the store's account could.
fn writable_again(path: &Path) {
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own entry made writable again, to change a file of it"
    )]
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("writable");
}

/// The user ID this test runs as, which owns what it writes.
pub(super) fn own() -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata("/proc/self").expect("this process").uid()
}

/// The places of a store at `store`, asked at `at`, of a run of `tier`.
fn places(store: &Path, at: &Path, tier: Option<&str>, within: Duration) -> Places {
    Places {
        store: store.to_path_buf(),
        at: at.to_path_buf(),
        tier: tier.map(str::to_owned),
        owner: Some(own()),
        within: (within, within, within),
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-CI-6254. Technique: property -- a part of the key
    /// drawn and changed alone. Oracle: specification (item 1 of the brief:
    /// every part the bytes depend on moves the key's name).
    #[test]
    fn each_part_of_the_key_changed_alone_moves_its_name(
        part in 0_usize..10,
        value in "[a-z0-9.:-]{1,12}",
    ) {
        let base = a_key(Part::Set);
        let mut key = base.clone();
        match part {
            0 => key.part = Part::Tested,
            1 => key.tree.push_str(&value),
            2 => key.stated[0].1.push_str(&value),
            3 => key.stated[1].1.push_str(&value),
            4 => key.stated[2].1.push_str(&value),
            5 => key.compiler[0].push_str(&value),
            6 => key.cargo.push_str(&value),
            7 => key.sysroot[0].1.push_str(&value),
            8 => key.crates.push_str(&value),
            _ => key.tools[1].1.push_str(&value),
        }
        prop_assert_ne!(key.name(), base.name());
        prop_assert_ne!(key.text(), base.text());
        prop_assert_eq!(base.name(), crate::digest::of_bytes(base.text().as_bytes()));
    }
}

/// The dpkg status of a machine of the test's: `build-essential` installed for one
/// architecture, `pkg-config` half removed, nothing else of the list.
const STATUS: &str = "Package: build-essential\nStatus: install ok installed\nArchitecture: amd64\n\
                      Version: 4:14.2.0-1\n\nPackage: pkg-config\nStatus: deinstall ok \
                      config-files\nArchitecture: amd64\nVersion: 1.8.1-4\n\n";

/// A checkout of the test's at `root`: this checkout's list of tools and a
/// sysroot's pin.
fn keyed_checkout(root: &Path, pin: &str) {
    std::fs::create_dir_all(root.join("ci")).expect("made");
    std::fs::copy(TOOLS, root.join(atomos_conformance::tools::LIST)).expect("the list of tools");
    std::fs::create_dir_all(root.join(crate::sysroot::PINS)).expect("made");
    std::fs::write(root.join(crate::sysroot::PINS).join("openzfs.pin"), pin).expect("a pin");
    std::fs::write(root.join(crate::sysroot::PINS).join("README"), "no pin").expect("a file");
}

/// A machine of the test's, its crates.io's crates from crates.io.
fn a_machine() -> Machine {
    Machine {
        tree: "4b825dc642cb6eb9a060e54bf8d69288fbee4904".to_owned(),
        head: None,
        compiler: "rustc 1.101.0\ncommit-hash: fedcba98\n".to_owned(),
        cargo: "cargo 1.101.0 (0 2026-12-01)\n".to_owned(),
        crates: CRATES_IO.to_owned(),
        configured: None,
        packages: STATUS.to_owned(),
    }
}

/// The revision a run of the test's states, every variable of it.
fn the_statement() -> Vec<(String, String)> {
    vec![
        ("ATOMOS_COMMIT".to_owned(), "0123abc".to_owned()),
        ("ATOMOS_COMMIT_DATE".to_owned(), "2026-12-31".to_owned()),
        ("ATOMOS_TOOLCHAIN".to_owned(), "1.101.0 fedcba98".to_owned()),
    ]
}

/// Verifies: REQ-CI-6254. Technique: equivalence -- one checkout's files at
/// two paths, the machine's answers the same; then a pin, the packages and
/// what no key can say changed. Oracle: the two-path proof of the brief --
/// the checkout's path is no part of the key -- and the list's rows.
#[test]
fn a_key_is_stated_from_the_machine_and_the_checkout_and_not_its_path() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let (one, other) = (scratch.path().join("one"), scratch.path().join("a/b/other"));
    keyed_checkout(&one, "component openzfs 2.4.5\n");
    keyed_checkout(&other, "component openzfs 2.4.5\n");
    let machine = a_machine();
    let stated = the_statement();
    let at_one = key(&one, Part::Set, &stated, &machine).expect("stated");
    let at_other = key(&other, Part::Set, &stated, &machine).expect("stated");
    assert_eq!(at_one, at_other, "the path is no part of it");
    assert_eq!(
        at_one.sysroot,
        [(
            "openzfs.pin".to_owned(),
            crate::digest::of_bytes(b"component openzfs 2.4.5\n")
        )]
    );
    assert_eq!(at_one.compiler, ["rustc 1.101.0", "commit-hash: fedcba98"]);
    assert_eq!(at_one.cargo, "cargo 1.101.0 (0 2026-12-01)");
    let packages = crate::tools::read_file(Path::new(TOOLS))
        .expect("the list")
        .into_iter()
        .filter(|tool| tool.kind == atomos_conformance::tools::Kind::Package)
        .count();
    assert_eq!(at_one.tools.len(), packages, "every package once");
    assert!(
        at_one
            .tools
            .contains(&("build-essential:amd64".to_owned(), "4:14.2.0-1".to_owned())),
        "{:?}",
        at_one.tools
    );
    assert!(
        at_one
            .tools
            .contains(&("pkg-config".to_owned(), "absent".to_owned())),
        "one about to be removed is not installed: {:?}",
        at_one.tools
    );
    keyed_checkout(&other, "component openzfs 2.4.6\n");
    let repinned = key(&other, Part::Set, &stated, &machine).expect("stated");
    assert_ne!(repinned.name(), at_one.name(), "another pin");
    let mut configured = machine.clone();
    configured.configured = Some(PathBuf::from("/srv/work/blocks/.cargo/config.toml"));
    assert!(
        matches!(
            key(&one, Part::Set, &stated, &configured),
            Err(Error::Configured(found)) if found == Path::new("/srv/work/blocks/.cargo/config.toml")
        ),
        "cargo's configuration above the checkout: no key"
    );
    let mut upgraded = machine.clone();
    upgraded.packages = STATUS.replace("4:14.2.0-1", "4:14.2.0-2");
    assert_ne!(
        key(&one, Part::Set, &stated, &upgraded)
            .expect("stated")
            .name(),
        at_one.name(),
        "another version of a tool"
    );
    let mut broken = machine.clone();
    broken.tree.push('\n');
    assert!(matches!(
        key(&one, Part::Set, &stated, &broken),
        Err(Error::Unkeyable("tree"))
    ));
    let multiline = vec![("ATOMOS_COMMIT".to_owned(), "a\nb".to_owned())];
    assert!(matches!(
        key(&one, Part::Set, &multiline, &machine),
        Err(Error::Unkeyable("statement"))
    ));
    let mut unreadable = machine;
    unreadable.packages = "Package: gcc\nStatus: what\n".to_owned();
    assert!(matches!(
        key(&one, Part::Set, &stated, &unreadable),
        Err(Error::Status(_))
    ));
    let nothing = scratch.path().join("nothing");
    std::fs::create_dir_all(&nothing).expect("made");
    assert!(matches!(
        key(&nothing, Part::Set, &stated, &upgraded),
        Err(Error::Tools(_))
    ));
}

/// Verifies: REQ-CI-6254. Technique: property of the key's parts, each of
/// the machine's answers and each variable stated changed alone; then what
/// is no part of the bytes -- `HEAD`'s commit, a pin's time, the crates'
/// directory for crates.io -- changed. Oracle: the brief's key, each part
/// of which changed alone moves it (finding 3 of the second review of
/// releasesetonce).
#[test]
fn each_answer_of_the_machine_and_each_variable_stated_changed_alone_moves_the_key() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let one = scratch.path().join("one");
    keyed_checkout(&one, "component openzfs 2.4.5\n");
    let machine = a_machine();
    let stated = the_statement();
    let at_one = key(&one, Part::Set, &stated, &machine).expect("stated");
    // Each of the machine's answers and each variable stated changed
    // alone moves the key's name.
    let named = |machine: &Machine, stated: &[(String, String)]| {
        key(&one, Part::Set, stated, machine)
            .expect("stated")
            .name()
    };
    let changed = |change: &dyn Fn(&mut Machine)| {
        let mut changed = machine.clone();
        change(&mut changed);
        named(&changed, &stated)
    };
    for (what, moved) in [
        (
            "the tree",
            changed(&|machine| machine.tree = "5".repeat(40)),
        ),
        (
            "rustc -vV",
            changed(&|machine| machine.compiler = machine.compiler.replace("fedcba98", "fedcba99")),
        ),
        (
            "rustc -vV's line of its host",
            changed(&|machine| {
                machine
                    .compiler
                    .push_str("host: aarch64-unknown-linux-gnu\n");
            }),
        ),
        (
            "cargo -V",
            changed(&|machine| machine.cargo = "cargo 1.101.1 (0 2026-12-01)\n".to_owned()),
        ),
        (
            "crates.io's crates from another place",
            changed(&|machine| {
                machine.crates = "registry sparse+https://mirror.example/".to_owned();
            }),
        ),
    ] {
        assert_ne!(moved, at_one.name(), "{what}");
    }
    for (at, variable) in stated.iter().enumerate() {
        let mut restated = stated.clone();
        restated[at].1.push('1');
        assert_ne!(named(&machine, &restated), at_one.name(), "{}", variable.0);
        let mut unstated = stated.clone();
        unstated.remove(at);
        assert_ne!(
            named(&machine, &unstated),
            at_one.name(),
            "{} not stated",
            variable.0
        );
    }
    // Neither where it runs nor when: HEAD's commit, a pin's time, another
    // statement later keep the name; crates.io and a directory of its
    // crates key alike.
    let mut headed = machine.clone();
    headed.head = Some(("1".repeat(40), machine.tree.clone()));
    assert_eq!(named(&headed, &stated), at_one.name(), "HEAD's commit");
    let pin = one.join(crate::sysroot::PINS).join("openzfs.pin");
    std::fs::File::options()
        .write(true)
        .open(&pin)
        .and_then(|file| file.set_modified(std::time::SystemTime::UNIX_EPOCH))
        .expect("its time moved");
    assert_eq!(named(&machine, &stated), at_one.name(), "a pin's time");
    let mut directory = machine.clone();
    directory.crates = Crates::Directory(PathBuf::from(super::CRATES)).keyed();
    assert_eq!(
        named(&directory, &stated),
        at_one.name(),
        "the host's crate store, as crates.io"
    );
}

/// Verifies: REQ-CI-6254. Technique: equivalence classes of a cargo home's
/// configuration -- none, one naming no source, the crate store's tables
/// as a slot's home and the builder's write them, `config` beside
/// `config.toml`, a registry, a replacement of no kind, no TOML. Oracle:
/// cargo's configuration (doc.rust-lang.org/cargo/reference/config.html,
/// "Hierarchical structure" and `[source]`): the source that replaces
/// crates.io is where the crates' paths the programs hold come from, and
/// the file without the extension wins.
#[test]
fn where_cargo_reads_crates_io_s_crates_from_is_its_home_s_word() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let home = scratch.path();
    assert_eq!(
        super::crates(home).expect("read"),
        Crates::CratesIo,
        "no file"
    );
    std::fs::write(home.join("config.toml"), "[net]\nretry = 3\n").expect("written");
    assert_eq!(
        super::crates(home).expect("read"),
        Crates::CratesIo,
        "no source"
    );
    let vm = "# vm-lib.sh, \"Crate store\"\n[source.crates-io]\nreplace-with = \"atomos\"\n\n\
              [source.atomos]\ndirectory = \"/srv/work/crates\"\n";
    std::fs::write(home.join("config.toml"), vm).expect("written");
    assert_eq!(
        super::crates(home).expect("read"),
        Crates::Directory(PathBuf::from("/srv/work/crates"))
    );
    std::fs::write(home.join("config.toml"), super::crates_config()).expect("written");
    assert_eq!(
        super::crates(home).expect("read"),
        Crates::Directory(PathBuf::from(super::CRATES)),
        "the builder's home, as a slot's"
    );
    std::fs::write(
        home.join("config.toml"),
        "[source.crates-io]\nreplace-with = \"vendored\"\n[source.vendored]\ndirectory = \"vendor\"\n",
    )
    .expect("written");
    let vendored = home.parent().expect("above the home").join("vendor");
    assert_eq!(
        super::crates(home).expect("read"),
        Crates::Directory(vendored.clone()),
        "a relative path beside the configuration's directory, as cargo reads it"
    );
    for source in [
        Crates::CratesIo,
        Crates::Directory(PathBuf::from(super::CRATES)),
    ] {
        assert_eq!(source.keyed(), CRATES_IO, "{source:?}");
    }
    assert_eq!(
        Crates::Directory(vendored.clone()).keyed(),
        format!("directory {}", vendored.display()),
        "another directory keys apart: its crates may be changed with their checksums"
    );
    std::fs::write(
        home.join("config"),
        "[source.crates-io]\nreplace-with = \"mirror\"\n[source.mirror]\n\
         registry = \"sparse+https://mirror.example/\"\n",
    )
    .expect("written");
    let mirror = super::crates(home).expect("read");
    assert_eq!(
        mirror,
        Crates::Other("registry sparse+https://mirror.example/".to_owned()),
        "config before config.toml"
    );
    assert_eq!(mirror.keyed(), "registry sparse+https://mirror.example/");
    std::fs::write(
        home.join("config"),
        "[source.crates-io]\nreplace-with = \"elsewhere\"\n",
    )
    .expect("written");
    assert_eq!(
        super::crates(home).expect("read"),
        Crates::Other("replaced by elsewhere".to_owned())
    );
    std::fs::write(home.join("config"), "[source\n").expect("written");
    assert!(matches!(
        super::crates(home),
        Err(Error::Unconfigured { path, .. }) if path == home.join("config")
    ));
    std::fs::remove_file(home.join("config")).expect("removed");
    std::fs::create_dir(home.join("config")).expect("made");
    assert!(matches!(
        super::crates(home),
        Err(Error::Unread { path, .. }) if path == home.join("config")
    ));
}

/// Verifies: REQ-CI-6254. Technique: a dpkg status of a tool and what it
/// needs -- a version, alternatives one of which is installed, a virtual
/// package, a package no tool needs, a tool not installed. Oracle: dpkg's
/// relations (Debian Policy 7.1, 7.5): a compiler or linker a tool pulls
/// in keys its entries.
#[test]
fn the_packages_a_tool_needs_are_keyed_with_it() {
    let status = "Package: build-essential\nStatus: install ok installed\nArchitecture: amd64\n\
                  Version: 12.12\nDepends: gcc-14 (>= 14.2), make | bmake, c-compiler\n\n\
                  Package: gcc-14\nStatus: install ok installed\nArchitecture: amd64\n\
                  Version: 14.2.0-19\nDepends: binutils (>= 2.44)\n\n\
                  Package: binutils\nStatus: install ok installed\nArchitecture: amd64\n\
                  Version: 2.44-3\n\n\
                  Package: make\nStatus: install ok installed\nArchitecture: amd64\n\
                  Version: 4.4.1-2\n\n\
                  Package: clang-19\nStatus: install ok installed\nArchitecture: amd64\n\
                  Version: 1:19.1.7-3\nProvides: c-compiler\n\n\
                  Package: cowsay\nStatus: install ok installed\nArchitecture: all\n\
                  Version: 3.03+dfsg2-8\n\n";
    let listed = ["build-essential".to_owned(), "graphviz".to_owned()];
    let pairs = |rows: &[(&str, &str)]| -> Vec<(String, String)> {
        rows.iter()
            .map(|(name, version)| ((*name).to_owned(), (*version).to_owned()))
            .collect()
    };
    assert_eq!(
        super::needed(&listed, status).expect("read"),
        pairs(&[
            ("binutils:amd64", "2.44-3"),
            ("build-essential:amd64", "12.12"),
            ("clang-19:amd64", "1:19.1.7-3"),
            ("gcc-14:amd64", "14.2.0-19"),
            ("graphviz", "absent"),
            ("make:amd64", "4.4.1-2"),
        ])
    );
    let upgraded = status.replace("2.44-3", "2.44-4");
    assert_ne!(
        super::needed(&listed, &upgraded).expect("read"),
        super::needed(&listed, status).expect("read"),
        "the linker upgraded"
    );
    // A package needed twice, one needed by its name and by a name it
    // provides, and one of no architecture: each keyed once, the last by
    // its name alone.
    let twice = "Package: tool\nStatus: install ok installed\nArchitecture: amd64\n\
                 Version: 1\nDepends: make, c-compiler, clang-19, data\n\n\
                 Package: make\nStatus: install ok installed\nArchitecture: amd64\n\
                 Version: 4.4.1-2\n\n\
                 Package: clang-19\nStatus: install ok installed\nArchitecture: amd64\n\
                 Version: 1:19.1.7-3\nProvides: c-compiler\n\n\
                 Package: data\nStatus: install ok installed\nVersion: 2025b\n\n";
    assert_eq!(
        super::needed(&["tool".to_owned(), "make".to_owned()], twice).expect("read"),
        pairs(&[
            ("clang-19:amd64", "1:19.1.7-3"),
            ("data", "2025b"),
            ("make:amd64", "4.4.1-2"),
            ("tool:amd64", "1"),
        ])
    );
    assert!(matches!(
        super::needed(&listed, "Package: gcc\nStatus: what\n"),
        Err(Error::Status(_))
    ));
}

/// Verifies: REQ-CI-6254. Technique: equivalence classes of a checkout's
/// `HEAD` against its working tree. Oracle: a tree that is no named commit
/// has no entry (item 2 of the brief).
#[test]
fn a_working_tree_is_a_named_commit_only_where_it_is_head_s_tree() {
    let machine = |head: Option<(&str, &str)>| Machine {
        tree: "t1".to_owned(),
        head: head.map(|(commit, tree)| (commit.to_owned(), tree.to_owned())),
        compiler: String::new(),
        cargo: String::new(),
        crates: String::new(),
        configured: None,
        packages: String::new(),
    };
    assert_eq!(machine(Some(("c1", "t1"))).named(), Some("c1"));
    assert_eq!(machine(Some(("c1", "t2"))).named(), None, "changed files");
    assert_eq!(machine(None).named(), None, "no commit at all");
}

/// Verifies: REQ-CI-6254. Technique: scenario on a checkout of the test's
/// own, a repository with a commit: clean, then a file changed, then
/// cargo's configuration planted in the directory above it. Oracle: Git's
/// own names of the commit and its tree; the planted file's path, found
/// by this machine and refused by the key.
#[test]
fn this_machine_names_the_commit_of_a_clean_checkout_and_none_of_a_changed_one() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let checkout = scratch.path().join("checkout");
    std::fs::create_dir(&checkout).expect("made");
    let root = checkout.as_path();
    let git = |arguments: &[&str]| {
        let said = crate::repository::asked(root, arguments, None).expect("git agrees");
        String::from_utf8_lossy(&said).trim().to_owned()
    };
    git(&["init", "-q"]);
    std::fs::write(root.join("file"), "one\n").expect("written");
    // No commit yet: HEAD names none.
    let unborn = Machine::this(root);
    git(&["add", "file"]);
    git(&[
        "-c",
        "user.name=test",
        "-c",
        "user.email=",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-q",
        "-m",
        "one",
    ]);
    let head = git(&["rev-parse", "HEAD"]);
    let machine = Machine::this(root);
    // A machine without dpkg's status is none this reads: said, not
    // guessed.
    match machine {
        Ok(machine) => {
            assert_eq!(unborn.expect("the same machine").named(), None, "no commit");
            assert_eq!(machine.named(), Some(head.as_str()));
            assert_eq!(machine.tree, git(&["rev-parse", "HEAD^{tree}"]));
            assert!(machine.compiler.contains("commit-hash: "), "{machine:?}");
            assert!(machine.cargo.starts_with("cargo "), "{machine:?}");
            std::fs::write(root.join("file"), "two\n").expect("changed");
            let changed = Machine::this(root).expect("the same machine");
            assert_eq!(changed.named(), None, "a changed file");
            // Cargo's configuration above the checkout, as an earlier block
            // could leave it: found, and no key stated beneath it.
            let planted = scratch.path().join(".cargo/config.toml");
            std::fs::create_dir(scratch.path().join(".cargo")).expect("made");
            std::fs::write(&planted, "[source.crates-io]\n").expect("left");
            let beneath = Machine::this(root).expect("the same machine");
            assert_eq!(beneath.configured.as_ref(), Some(&planted));
            let (keyed, _) = super::keyed(root, Part::Set, &[]);
            assert!(
                matches!(&keyed, Err(Error::Configured(found)) if *found == planted),
                "{keyed:?}"
            );
            // `__store key` there: refused beneath the planted file,
            // stated once it is gone -- its revision a stand-in's.
            keyed_checkout(root, "component openzfs 2.4.5\n");
            std::fs::write(
                root.join("ci/revision.py"),
                "print('ATOMOS_COMMIT=0123abc')\nprint('ATOMOS_COMMIT_DATE=2026-12-31')\n",
            )
            .expect("a stand-in");
            let (output, kept) = Output::kept(false);
            let status = super::main(&output, root, &Command::Key(Part::Set));
            assert_eq!(status, std::process::ExitCode::FAILURE);
            assert!(kept.status().contains(".cargo"), "{}", kept.status());
            std::fs::remove_file(&planted).expect("removed");
            let status = super::main(&output, root, &Command::Key(Part::Set));
            assert_eq!(status, std::process::ExitCode::SUCCESS, "{}", kept.status());
            assert!(
                kept.answered().starts_with("part set\n"),
                "{}",
                kept.answered()
            );
        }
        Err(error) => assert!(
            matches!(&error, Error::Unread { path, .. } if path.as_path() == Path::new(atomos_debian::status::PATH)),
            "{}",
            atomos_error::said(&error)
        ),
    }
    let (keyed, named) = super::keyed(&scratch.path().join("no checkout"), Part::Set, &[]);
    assert!(keyed.is_err(), "{keyed:?}");
    assert_eq!(named, None);
}

/// Verifies: REQ-CI-6254. Technique: round trip, and each malformed form.
/// Oracle: the record's grammar.
#[test]
fn a_record_is_read_back_as_written_and_refused_for_another_key_or_out_of_form() {
    let key = a_key(Part::Set).text();
    let record = Record {
        key: key.clone(),
        sums: Digest::of_content(b"sums"),
        placed: vec![("release".to_owned(), "atomos".to_owned())],
    };
    let text = record.written();
    assert_eq!(Record::read(&text, &key), Some(record));
    assert_eq!(Record::read(&text, &a_key(Part::Tested).text()), None);
    for broken in [
        text.replace("sums ", "sum "),
        text.replace("placed release atomos", "placed release"),
        text.replace("placed release", "placed .hidden"),
        text.replace("placed release atomos", "placed release ../atomos"),
        text.trim_end().to_owned(),
        format!("{key}sums {}\n", Digest::of_content(b"sums")),
        text.replace(&format!("sums {}", Digest::of_content(b"sums")), "sums 12"),
    ] {
        assert_eq!(Record::read(&broken, &key), None, "{broken}");
    }
}

/// Verifies: REQ-CI-6255. Technique: scenario -- an entry written, taken
/// into a target directory, and held there. Oracle: the bytes written and
/// the entry's sums; the record kept for `--unchanged`.
#[test]
fn an_entry_is_taken_into_each_program_s_profile_and_held_to_its_sums() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let store = scratch.path().join("store");
    let key = a_key(Part::Set);
    let digest = stored(&store, &key, &PROGRAMS);
    let entry = store.join(key.name());
    let mode = |path: &Path| std::fs::metadata(path).expect("there").permissions().mode() & 0o777;
    assert_eq!(mode(&entry), 0o555);
    assert_eq!(mode(&entry.join(SUMS)), 0o444);
    assert_eq!(mode(&entry.join(RECORD)), 0o444);
    assert_eq!(mode(&entry.join("atomos")), 0o555);
    let target = scratch.path().join("target");
    let taken = take(&store, own(), &key, &target).expect("taken");
    assert_eq!(taken.name, key.name());
    assert_eq!(taken.digest, digest);
    assert_eq!(taken.programs, 3);
    for (profile, name, bytes) in PROGRAMS {
        let laid = target.join(profile).join(name);
        assert_eq!(std::fs::read(&laid).expect("laid"), bytes, "{name}");
        assert_eq!(mode(&laid), 0o755, "{name}");
    }
    assert_eq!(
        Digest::of_file(&entry.join(SUMS)).expect("read"),
        digest,
        "the record's digest is the sums' own"
    );
    assert_eq!(
        unchanged(&target, &key).expect("held"),
        Some(key.name()),
        "--unchanged holds what was taken to its sums"
    );
    assert!(matches!(
        take(&store, own(), &a_key(Part::Tested), &target),
        Err(Untook::Absent)
    ));
    // Taken again, over what is there.
    take(&store, own(), &key, &target).expect("taken again");
    forget(&target, Part::Set).expect("forgotten");
    assert!(!target.join(RELEASE).join(TAKEN).join("set").exists());
    assert_eq!(unchanged(&target, &key).expect("nothing taken"), None);
    forget(&target, Part::Set).expect("forgotten twice");
}

/// Verifies: REQ-CI-6255. Technique: fault injection -- one byte of one
/// program changed after the entry was written. Oracle: item 4 of the
/// brief: the whole entry refused at the take, nothing of it left laid,
/// and the run builds anew and says so.
#[test]
fn a_program_changed_after_the_entry_was_written_is_refused_and_nothing_of_it_is_left() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let store = scratch.path().join("store");
    let key = a_key(Part::Set);
    stored(&store, &key, &PROGRAMS);
    let entry = store.join(key.name());
    writable_again(&entry);
    let changed = entry.join("atomos-init");
    writable_again(&changed);
    let mut bytes = std::fs::read(&changed).expect("read");
    bytes[0] ^= 1;
    std::fs::write(&changed, bytes).expect("one byte changed");
    let target = scratch.path().join("target");
    let refused = take(&store, own(), &key, &target).expect_err("refused");
    assert!(
        matches!(&refused, Untook::Refused { file } if file == "atomos-init"),
        "{}",
        atomos_error::said(&refused)
    );
    for (profile, name, _) in PROGRAMS {
        assert!(!target.join(profile).join(name).exists(), "{name} not left");
    }
    assert_eq!(unchanged(&target, &key).expect("nothing kept"), None);

    // As a run meets it: said, and built by the run itself.
    let (output, kept) = Output::kept(false);
    let places = places(
        &store,
        &scratch.path().join("no socket"),
        None,
        Duration::ZERO,
    );
    let provision = provided(
        &Asking {
            places: &places,
            checkout: Path::new("/srv/work/blocks/a"),
            target: &target,
            ask: &super::ask,
        },
        Ok(&key),
        Some("0123abc"),
        &output,
    );
    assert!(
        matches!(&provision, Provision::Built { name: Some(name), why } if *name == key.name() && why.contains("atomos-init")),
        "{provision:?}"
    );
    assert!(
        kept.status()
            .contains(&format!("release: refused {} atomos-init", key.name())),
        "{}",
        kept.status()
    );
}

/// Verifies: REQ-CI-6255, REQ-CI-6259. Technique: fault injection -- a
/// planted entry of another key under this key's name, a store of another
/// account's, a program another may write, its sums changed, its record
/// listing another program, its record missing. Oracle: no program is
/// served under a key that is not its own (D-20261230-0704, by analogy),
/// nor from a place the store's account does not hold alone (the ruling of
/// 2026-12-31 10:14).
#[test]
fn an_entry_of_another_key_or_with_its_sums_changed_is_refused() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let target = scratch.path().join("target");
    let key = a_key(Part::Set);
    // Another key's entry, moved under this one's name.
    let planted = scratch.path().join("planted");
    let other = a_key(Part::Tested);
    stored(&planted, &other, &PROGRAMS);
    std::fs::create_dir_all(&planted).expect("there");
    writable_again(&planted);
    atomos_syscall_process::replacement::moved(
        atomos_syscall_process::replacement::Name::path(&planted.join(other.name())),
        atomos_syscall_process::replacement::Name::path(&planted.join(key.name())),
        atomos_syscall_process::replacement::Existing::Refused,
    )
    .expect("planted");
    assert!(matches!(
        take(&planted, own(), &key, &target),
        Err(Untook::Refused { file }) if file == RECORD
    ));

    let store = scratch.path().join("store");
    stored(&store, &key, &PROGRAMS);
    // Held by another account: as a store a slot made before the store's
    // own, or planted after an eviction.
    assert!(matches!(
        take(&store, own() + 1, &key, &target),
        Err(Untook::Unowned(path)) if path == store
    ));
    let entry = store.join(key.name());
    let program = entry.join("atomos-init");
    for mode in [0o575, 0o557] {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test's own program made writable by another"
        )]
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(mode))
            .expect("another may write it");
        assert!(matches!(
            take(&store, own(), &key, &target),
            Err(Untook::Unowned(path)) if path == program
        ));
    }
    for (profile, name, _) in PROGRAMS {
        assert!(!target.join(profile).join(name).exists(), "{name} not left");
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own program made read-only again"
    )]
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o555)).expect("again");
    writable_again(&entry);
    let sums = entry.join(SUMS);
    writable_again(&sums);
    let original = std::fs::read(&sums).expect("read");
    std::fs::write(&sums, [&original[..], b"00\n"].concat()).expect("changed");
    assert!(matches!(
        take(&store, own(), &key, &target),
        Err(Untook::Refused { file }) if file == SUMS
    ));
    // Sums of their form whose digest the record keeps, listing another
    // program than the record places.
    let other_sums = format!("{}  atomos\n", "0".repeat(64));
    std::fs::write(&sums, &other_sums).expect("written");
    let record = entry.join(RECORD);
    writable_again(&record);
    let text = std::fs::read_to_string(&record).expect("read");
    let sums_line = text
        .lines()
        .find(|line| line.starts_with("sums "))
        .expect("its sums")
        .to_owned();
    let rewritten = text.replace(
        &sums_line,
        &format!("sums {}", Digest::of_content(other_sums.as_bytes())),
    );
    std::fs::write(&record, &rewritten).expect("written");
    assert!(matches!(
        take(&store, own(), &key, &target),
        Err(Untook::Refused { file }) if file == SUMS
    ));
    // Sums out of their form, under the record's digest.
    std::fs::write(&sums, b"no sums\n").expect("written");
    std::fs::write(
        &record,
        text.replace(
            &sums_line,
            &format!("sums {}", Digest::of_content(b"no sums\n")),
        ),
    )
    .expect("written");
    assert!(matches!(
        take(&store, own(), &key, &target),
        Err(Untook::Refused { file }) if file == SUMS
    ));
    std::fs::remove_file(&record).expect("removed");
    assert!(matches!(
        take(&store, own(), &key, &target),
        Err(Untook::Failed(Error::Unread { .. }))
    ));
}

/// Verifies: REQ-CI-6255. Technique: fault injection on a set taken -- a
/// program laid changed, the sums kept changed, the record kept
/// unreadable. Oracle: the release step's `--unchanged`, read for a set
/// taken as "what is laid equals the entry's sums".
#[test]
fn unchanged_holds_a_set_taken_to_its_entry_s_sums() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let store = scratch.path().join("store");
    let key = a_key(Part::Set);
    stored(&store, &key, &PROGRAMS);
    let target = scratch.path().join("target");
    take(&store, own(), &key, &target).expect("taken");
    let laid = target.join("release-compositor/atomos-compositor");
    std::fs::write(&laid, b"another compositor").expect("changed");
    assert!(matches!(
        unchanged(&target, &key),
        Err(Untook::Refused { file }) if file == "atomos-compositor"
    ));
    std::fs::remove_file(&laid).expect("removed");
    assert!(matches!(
        unchanged(&target, &key),
        Err(Untook::Failed(Error::Unread { .. }))
    ));
    take(&store, own(), &key, &target).expect("taken again");
    let kept = target.join(RELEASE).join(TAKEN).join("set");
    std::fs::write(kept.join(SUMS), b"other\n").expect("changed");
    assert!(matches!(
        unchanged(&target, &key),
        Err(Untook::Refused { file }) if file == SUMS
    ));
    std::fs::write(kept.join(SUMS), format!("{}  x\n", "0".repeat(64))).expect("changed");
    let record = std::fs::read_to_string(kept.join(RECORD)).expect("read");
    let sums_line = record
        .lines()
        .find(|line| line.starts_with("sums "))
        .expect("its sums")
        .to_owned();
    std::fs::write(
        kept.join(RECORD),
        record.replace(
            &sums_line,
            &format!(
                "sums {}",
                Digest::of_content(format!("{}  x\n", "0".repeat(64)).as_bytes())
            ),
        ),
    )
    .expect("rewritten");
    assert!(matches!(
        unchanged(&target, &key),
        Err(Untook::Refused { file }) if file == "atomos"
    ));
    std::fs::write(kept.join(SUMS), b"not sums").expect("changed");
    std::fs::write(
        kept.join(RECORD),
        record.replace(
            &sums_line,
            &format!("sums {}", Digest::of_content(b"not sums")),
        ),
    )
    .expect("rewritten");
    assert!(matches!(
        unchanged(&target, &key),
        Err(Untook::Refused { file }) if file == SUMS
    ));
    std::fs::write(kept.join(RECORD), format!("{}no sums\n", key.text())).expect("written");
    assert!(matches!(
        unchanged(&target, &key),
        Err(Untook::Refused { file }) if file == RECORD
    ));
    // A record of another key: nothing of this run's key was taken.
    std::fs::write(kept.join(RECORD), "no record").expect("written");
    assert_eq!(unchanged(&target, &key).expect("another key's"), None);
    std::fs::remove_file(kept.join(RECORD)).expect("removed");
    std::fs::create_dir(kept.join(RECORD)).expect("a directory in its place");
    assert!(matches!(
        unchanged(&target, &key),
        Err(Untook::Failed(Error::Unread { .. }))
    ));
    assert!(forget(&target, Part::Set).is_ok());
    std::fs::create_dir_all(target.join(RELEASE).join(TAKEN)).expect("made");
    std::fs::write(target.join(RELEASE).join(TAKEN).join("set"), "a file").expect("written");
    assert!(matches!(
        forget(&target, Part::Set),
        Err(Error::Unwritten { .. })
    ));
}

/// Verifies: REQ-CI-6256. Technique: equivalence classes of cargo's
/// artefact messages. Oracle: cargo's JSON messages' fields.
#[test]
fn the_programs_cargo_built_are_read_from_its_messages() {
    let artefact = |path: &str, fresh: bool| {
        format!("{{\"reason\":\"compiler-artifact\",\"fresh\":{fresh},\"executable\":\"{path}\"}}")
    };
    let messages = [
        artefact("/t/release/a", false),
        artefact("/t/release/b", true),
        artefact("/t/release/a", true),
        "{\"reason\":\"compiler-artifact\",\"fresh\":false,\"executable\":null}".to_owned(),
        "{\"reason\":\"compiler-artifact\",\"executable\":\"/t/release/c\"}".to_owned(),
        "{\"reason\":\"build-finished\",\"success\":true}".to_owned(),
        String::new(),
    ]
    .join("\n");
    assert_eq!(
        executables(&messages).expect("read"),
        [
            Executable {
                path: PathBuf::from("/t/release/a"),
                fresh: false
            },
            Executable {
                path: PathBuf::from("/t/release/b"),
                fresh: true
            },
            Executable {
                path: PathBuf::from("/t/release/c"),
                fresh: true
            },
        ]
    );
    assert!(matches!(executables("no json"), Err(Error::Built(_))));
}

/// Verifies: REQ-CI-6256. Technique: fault injection -- a program cargo
/// found built before, one outside a profile's directory, two of one name,
/// none, one holding its checkout's path; the release's tool left out.
/// Oracle: the ruling of 2026-12-31 10:14 -- the store's unit writes only
/// what it built itself -- and the two-path build of 2e09ef8e6bc, where
/// `atomos-manual-build` alone differed.
#[test]
fn an_entry_holds_only_programs_its_own_build_compiled() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let target = scratch.path().join("target");
    let into = scratch.path().join("entry");
    std::fs::create_dir_all(&into).expect("made");
    let mut programs = built(&target, &PROGRAMS[..1]);
    programs[0].fresh = true;
    assert!(matches!(
        laid(&programs, &at(&target), &into),
        Err(Error::Unbuilt(name)) if name == "atomos"
    ));
    let elsewhere = built(&scratch.path().join("elsewhere"), &PROGRAMS[..1]);
    assert!(matches!(
        laid(&elsewhere, &at(&target), &into),
        Err(Error::Misplaced(_))
    ));
    let deep = vec![Executable {
        path: target.join("release/deps/atomos"),
        fresh: false,
    }];
    assert!(matches!(
        laid(&deep, &at(&target), &into),
        Err(Error::Misplaced(_))
    ));
    let twice = built(
        &target,
        &[("release", "atomos", b"one"), ("other", "atomos", b"two")],
    );
    assert!(matches!(
        laid(&twice, &at(&target), &into),
        Err(Error::Twice(name)) if name == "atomos"
    ));
    let fresh_into = scratch.path().join("empty");
    std::fs::create_dir_all(&fresh_into).expect("made");
    assert!(matches!(
        laid(&[], &at(&target), &fresh_into),
        Err(Error::Nothing)
    ));
    let gone = vec![Executable {
        path: target.join("release/gone"),
        fresh: false,
    }];
    assert!(matches!(
        laid(&gone, &at(&target), &fresh_into),
        Err(Error::Unread { .. })
    ));
    let written_twice = built(&target, &PROGRAMS[..1]);
    let into_twice = scratch.path().join("twice");
    std::fs::create_dir_all(&into_twice).expect("made");
    laid(&written_twice, &at(&target), &into_twice).expect("laid once");
    assert!(
        matches!(
            laid(&written_twice, &at(&target), &into_twice),
            Err(Error::Unwritten { .. })
        ),
        "an entry's file is written once"
    );
    let key = a_key(Part::Set);
    assert!(
        matches!(
            written(&key, &[], &at(&target), &fresh_into),
            Err(Error::Nothing)
        ),
        "no entry of nothing"
    );
    // A program that reads its checkout where it was compiled holds the
    // checkout's path: refused, as the release's tool would be; the tool
    // itself left out, which every run that takes builds itself.
    let checkout = scratch.path();
    let mut bound = b"the manual's sources at ".to_vec();
    bound.extend_from_slice(checkout.as_os_str().as_encoded_bytes());
    bound.extend_from_slice(b"/crates/atomos-manual-build/../../manual");
    let with_tool = built(
        &target,
        &[
            ("release", "atomos", b"the command line"),
            ("release", "atomos-manual-build", &bound),
        ],
    );
    let bound_into = scratch.path().join("bound");
    std::fs::create_dir_all(&bound_into).expect("made");
    assert!(matches!(
        laid(&with_tool, &at(&target), &bound_into),
        Err(Error::Bound(name)) if name == "atomos-manual-build"
    ));
    let tools = ["atomos-manual-build".to_owned()];
    let tooled = Build {
        tools: &tools,
        ..at(&target)
    };
    let tooled_into = scratch.path().join("tooled");
    std::fs::create_dir_all(&tooled_into).expect("made");
    let (placed, listed) = laid(&with_tool, &tooled, &tooled_into).expect("laid");
    assert_eq!(placed, [("release".to_owned(), "atomos".to_owned())]);
    assert_eq!(
        String::from_utf8(listed.bytes()).expect("text"),
        format!("{}  atomos\n", Digest::of_content(b"the command line"))
    );
    assert!(
        !tooled_into.join("atomos-manual-build").exists(),
        "no tool in an entry"
    );
}

/// Verifies: REQ-CI-6257. Technique: decision table of the run's tier.
/// Oracle: item 5 of the brief -- stage 3's run, the release tier, builds
/// its own set; every other run tests.
#[test]
fn only_the_release_tier_s_run_publishes_and_it_builds_its_own_set_though_the_store_holds_it() {
    assert!(publishing(Some("release")));
    for tier in [None, Some("commit"), Some("feature"), Some("")] {
        assert!(!publishing(tier), "{tier:?}");
    }
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let store = scratch.path().join("store");
    let key = a_key(Part::Set);
    stored(&store, &key, &PROGRAMS);
    let target = scratch.path().join("target");
    let output = Output::kept(false).0;
    let socket = scratch.path().join("no socket");
    let ask = |tier: Option<&str>, named: Option<&str>, key: Result<&Key, &Error>| {
        let places = places(&store, &socket, tier, Duration::ZERO);
        provided(
            &Asking {
                places: &places,
                checkout: Path::new("/srv/work/blocks/a"),
                target: &target,
                ask: &super::ask,
            },
            key,
            named,
            &output,
        )
    };
    let published = ask(Some("release"), Some("0123abc"), Ok(&key));
    assert!(
        matches!(&published, Provision::Built { why, .. } if why.contains("ATOMOS_CI_TIER=release")),
        "{published:?}"
    );
    assert!(!target.join("release/atomos").exists(), "nothing taken");
    let unnamed = ask(None, None, Ok(&key));
    assert!(
        matches!(&unnamed, Provision::Built { why, .. } if why.contains("no named commit")),
        "{unnamed:?}"
    );
    let unkeyed = ask(None, Some("0123abc"), Err(&Error::Nothing));
    assert!(
        matches!(&unkeyed, Provision::Built { name: None, why } if why.contains("no key")),
        "{unkeyed:?}"
    );
    let tested = ask(Some("feature"), Some("0123abc"), Ok(&key));
    assert!(
        matches!(&tested, Provision::Taken(taken) if taken.name == key.name()),
        "{tested:?}"
    );
    let no_account = Places {
        owner: None,
        ..places(&store, &socket, None, Duration::ZERO)
    };
    let nowhere = provided(
        &Asking {
            places: &no_account,
            checkout: Path::new("/srv/work/blocks/a"),
            target: &target,
            ask: &super::ask,
        },
        Ok(&key),
        Some("0123abc"),
        &output,
    );
    assert!(
        matches!(&nowhere, Provision::Built { why, .. } if why.contains("has no account")),
        "{nowhere:?}"
    );
}

/// Verifies: REQ-CI-6256. Technique: equivalence classes of the asker's
/// crates' source -- crates.io and the host's crate store (one key line),
/// another directory, any other source. Oracle: the coordinator's decision
/// 1 (a) and (c) on the second review of releasesetonce: the builder reads
/// crates.io's crates from crates.io or the host's crate store, so an
/// asker whose source is another -- a directory of its own making among
/// them (finding 1 of the fourth interdiff review) -- has no entry of it
/// and asks for none.
#[test]
fn a_run_whose_crates_come_from_elsewhere_than_the_builder_s_builds_without_asking() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let store = scratch.path().join("store");
    let mirrored = Key {
        crates: Crates::Other("registry sparse+https://mirror.example/".to_owned()).keyed(),
        ..a_key(Part::Set)
    };
    stored(&store, &mirrored, &PROGRAMS);
    let places = places(&store, &scratch.path().join("asked"), None, Duration::ZERO);
    let target = scratch.path().join("target");
    let unasked = |_: &Path, _: &Request, _: Duration| -> Result<Answer, Error> {
        panic!("the store's unit asked for a key its builder never builds")
    };
    let asking = Asking {
        places: &places,
        checkout: Path::new("/srv/work/blocks/a"),
        target: &target,
        ask: &unasked,
    };
    let output = Output::kept(false).0;
    let provision = provided(&asking, Ok(&mirrored), Some("0123abc"), &output);
    assert!(
        matches!(&provision, Provision::Built { name: Some(name), why }
            if *name == mirrored.name()
                && why.contains("registry sparse+https://mirror.example/")
                && why.contains("not asked")),
        "{provision:?}"
    );
    assert!(!target.join("release/atomos").exists(), "nothing taken");
    let directory = Key {
        crates: Crates::Directory(PathBuf::from(super::CRATES)).keyed(),
        ..a_key(Part::Set)
    };
    let registry = Key {
        crates: Crates::CratesIo.keyed(),
        ..a_key(Part::Set)
    };
    assert_eq!(
        directory, registry,
        "the host's crate store keys as crates.io"
    );
    // A directory of the run's own making: its crates may differ from
    // crates.io's though cargo holds them to their checksums.
    let vendored = Key {
        crates: Crates::Directory(PathBuf::from("/srv/work/blocks/a/vendor")).keyed(),
        ..a_key(Part::Set)
    };
    stored(&store, &vendored, &PROGRAMS);
    let own = provided(&asking, Ok(&vendored), Some("0123abc"), &output);
    assert!(
        matches!(&own, Provision::Built { why, .. }
            if why.contains("directory /srv/work/blocks/a/vendor") && why.contains("not asked")),
        "{own:?}"
    );
    assert!(!target.join("release/atomos").exists(), "nothing taken");
    stored(&store, &registry, &PROGRAMS);
    assert!(
        matches!(
            provided(&asking, Ok(&directory), Some("0123abc"), &output),
            Provision::Taken(taken) if taken.name == registry.name()
        ),
        "a slot's run takes what a build from crates.io stored"
    );
}

/// Verifies: REQ-CI-6258. Technique: boundary values of the asker's waits.
/// Oracle: the coordinator's decision 2 (a) on the second review of
/// releasesetonce: an asker waits for a queued build about one whole
/// build's wall time at its 90th percentile (measured), the unit's
/// own queue bound apart and longer, so that it builds on for the next.
#[test]
fn an_asker_waits_for_a_queued_build_about_one_build_while_the_unit_waits_longer() {
    let (answered, queued, built) = Places::this().within;
    assert_eq!(answered, super::ANSWERED_WITHIN);
    assert_eq!(queued, super::QUEUE_WAITED_WITHIN, "the asker's own bound");
    assert_eq!(built, super::BUILT_WITHIN);
    assert!(queued >= super::BUILD_WALL_P90, "{queued:?}");
    assert_eq!(
        queued.as_secs().div_ceil(60),
        super::BUILD_WALL_P90.as_secs().div_ceil(60),
        "one build's wall time at its 90th percentile, to the minute: {queued:?}"
    );
    assert_eq!(queued.subsec_nanos(), 0);
    assert!(
        queued < super::QUEUED_WITHIN,
        "the unit builds on past an asker that gave up"
    );
}

/// Verifies: REQ-CI-6258. Technique: state transition of a key's mark --
/// made, held, let go, left by a builder that ended. Oracle: flock(2)'s
/// shared and exclusive locks, as the kernel answers them.
#[test]
fn a_second_asker_waits_on_the_mark_until_its_builder_lets_go_or_its_deadline() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let store = scratch.path();
    let name = "ab".repeat(32);
    assert_eq!(
        waited(store, &name, (Duration::ZERO, Duration::ZERO)).expect("asked"),
        Waited::Unmarked
    );
    let marked = mark(store, &name, "2026-12-31T23:00:00Z")
        .expect("made")
        .expect("this one's");
    let path = store.join(format!("{name}{BUILDING}"));
    assert_eq!(
        std::fs::read_to_string(&path).expect("read"),
        "2026-12-31T23:00:00Z\n"
    );
    assert!(
        mark(store, &name, "later").expect("asked").is_none(),
        "another builds it"
    );
    assert_eq!(
        waited(store, &name, (Duration::ZERO, Duration::ZERO)).expect("asked"),
        Waited::Overran
    );
    // Opened before the builder ends, as an asker that found it building.
    let opened = super::marked(store, &name).expect("opened").expect("there");
    let waiting = std::thread::spawn(move || {
        super::waited_on(opened, Instant::now() + Timeout::Answer.duration())
    });
    drop(marked);
    assert_eq!(
        waiting.join().expect("the waiter").expect("asked"),
        Waited::Ended,
        "woken by the builder's end"
    );
    assert!(!path.exists(), "its name goes with it");
    // A mark whose builder ended without taking it away: its lock is free,
    // and the next builder takes it over.
    std::fs::write(&path, "left\n").expect("left");
    let over = mark(store, &name, "now").expect("asked");
    assert!(over.is_some(), "taken over");
    drop(over);
    let unwritable = store.join("no such directory");
    assert!(matches!(
        mark(&unwritable, &name, "now"),
        Err(Error::Unwritten { .. })
    ));
    let plain = store.join("a file, no store");
    std::fs::write(&plain, "").expect("written");
    assert!(matches!(
        waited(&plain, &name, (Duration::ZERO, Duration::ZERO)),
        Err(Error::Unread { .. })
    ));
}

/// Verifies: REQ-CI-6258. Technique: state transition of a build marked --
/// queued past its time, started, started past its hour, ended; a start a
/// builder that ended left. Oracle: the coordinator's decision 7 (a) on the
/// review of releasesetonce: an asker's wait for a build counts from its
/// start, the queue before it bounded apart.
#[test]
fn an_asker_waits_for_a_queued_build_from_its_ask_and_a_started_one_from_its_start() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let store = scratch.path();
    let name = "cd".repeat(32);
    let long_ago = "2026-01-01T00:00:00Z";
    let within = (Timeout::Answer.duration(), Timeout::Answer.duration());
    let started = store.join(format!("{name}{}", super::STARTED));
    let held = mark(store, &name, long_ago)
        .expect("made")
        .expect("this one's");
    assert_eq!(
        waited(store, &name, within).expect("asked"),
        Waited::Overran,
        "asked long ago, never started: the queue's time is over"
    );
    held.started(long_ago).expect("noted");
    assert_eq!(
        waited(store, &name, within).expect("asked"),
        Waited::Overran,
        "started long ago: its hour is over"
    );
    held.started(&jiff::Timestamp::now().to_string())
        .expect("noted");
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| waited(store, &name, within));
        // The waiter may or may not have opened the mark yet: either way
        // it ends as the builder does.
        drop(held);
        let ended = waiting.join().expect("the waiter").expect("asked");
        assert!(
            matches!(ended, Waited::Ended | Waited::Unmarked),
            "started now: waited for until its builder let go, {ended:?}"
        );
    });
    assert!(!started.exists(), "its start gone with its mark");
    // A start a builder that ended without its mark's drop noted is none of
    // the next builder's.
    std::fs::write(store.join(format!("{name}{BUILDING}")), "left\n").expect("left");
    std::fs::write(&started, format!("{long_ago}\n")).expect("left");
    let over = mark(store, &name, "now")
        .expect("asked")
        .expect("taken over");
    assert!(!started.exists(), "the start left behind gone");
    drop(over);
}

/// Verifies: REQ-CI-6256. Technique: state transition -- the part of a
/// commit another unit builds, then stores and lets go of, then no note.
/// Oracle: finding 3 of the review of releasesetonce: a unit that found no
/// note before the mark reads it again once the mark is its own, so a part
/// stored meanwhile is never built again.
#[test]
fn a_part_stored_while_the_unit_waited_for_its_mark_is_answered_stored() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let store = scratch.path();
    let name = "ef".repeat(32);
    let key = "12".repeat(32);
    let other = mark(store, &name, "then")
        .expect("made")
        .expect("the other unit's");
    assert!(matches!(
        super::claimed(store, &name, "now"),
        Ok(super::Claim::Building)
    ));
    // The other unit stores it: its entry, its note, then its mark let go.
    std::fs::create_dir(store.join(&key)).expect("its entry");
    let note = store.join(format!("{name}{}", super::STORED));
    std::fs::write(&note, format!("{key}\n")).expect("its note");
    drop(other);
    let claim = super::claimed(store, &name, "now");
    assert!(
        matches!(&claim, Ok(super::Claim::Stored(found)) if *found == key),
        "{claim:?}"
    );
    assert!(
        !store.join(format!("{name}{BUILDING}")).exists(),
        "the mark let go again"
    );
    std::fs::remove_file(&note).expect("no note");
    assert!(matches!(
        super::claimed(store, &name, "now"),
        Ok(super::Claim::Held(_))
    ));
}

/// Verifies: REQ-CI-6258. Technique: equivalence classes of a request and
/// an answer. Oracle: the protocol's grammar.
#[test]
fn a_request_and_an_answer_are_read_in_their_one_form() {
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let asked = Request {
        part: Part::Set,
        commit: commit.to_owned(),
        checkout: PathBuf::from("/srv/work/blocks/atomos-a b"),
    };
    assert_eq!(
        asked.said(),
        format!("set {commit} /srv/work/blocks/atomos-a b\n")
    );
    assert_eq!(Request::read(&asked.said()).expect("read"), asked);
    let long = "ab".repeat(32);
    let tested = Request::read(&format!("tested {long} /c\n")).expect("read");
    assert_eq!(
        (
            tested.part,
            tested.commit.as_str(),
            tested.checkout.as_path()
        ),
        (Part::Tested, long.as_str(), Path::new("/c"))
    );
    assert_ne!(asked.mark(), tested.mark(), "a mark a part of a commit");
    assert_eq!(
        asked.mark(),
        crate::digest::of_bytes(format!("set {commit}").as_bytes())
    );
    for refused in [
        format!("set {commit} /c"),
        format!("all {commit} /c\n"),
        format!("set {} /c\n", commit.to_uppercase()),
        format!("set {} /c\n", &commit[1..]),
        format!("set {commit}\n"),
        format!("set {commit} relative\n"),
        format!("set {commit} /a\tb\n"),
        "set\n".to_owned(),
        String::new(),
    ] {
        assert!(
            matches!(Request::read(&refused), Err(Error::Request(_))),
            "{refused:?}"
        );
    }
    assert!(!super::speakable(Path::new("/a\nb")));
    assert!(!super::speakable(Path::new("")));
    for answer in [
        Answer::Stored(long.clone()),
        Answer::Building(long.clone()),
        Answer::Unknown,
    ] {
        assert_eq!(Answer::read(&format!("{}\n", answer.said())), answer);
    }
    assert_eq!(
        Answer::read("building nothing"),
        Answer::Other("building nothing".to_owned())
    );
    assert_eq!(Answer::read(""), Answer::Other(String::new()));
    assert_eq!(Answer::Other("x".to_owned()).said(), "x");
}

/// The builder's unit stood in for: the entry it lays is `entry_key`'s, of
/// the programs given -- with a file no entry holds where `extra` -- built
/// into a target of its own, and copied into the store's directory; or it
/// fails. It reads the commit from the unit's own fetch of it.
struct StandIn {
    /// The key the entry it writes is of.
    entry_key: Key,
    /// Whether it lays a file beside the entry's.
    extra: bool,
    /// Whether its build fails.
    fails: bool,
}

impl Builder for StandIn {
    fn built(&self, _: Option<&UnixStream>, request: &Request, into: &Path) -> Result<(), Error> {
        assert!(
            request.checkout.join("shallow").is_file(),
            "the commit fetched by the unit, at a depth of one"
        );
        if self.fails {
            return Err(Error::Sysroot);
        }
        let target = into.with_extension("target");
        let executables = built(&target, &PROGRAMS);
        written(&self.entry_key, &executables, &at(&target), into)?;
        if self.extra {
            std::fs::write(into.join("beside"), "more").expect("written");
        }
        Ok(())
    }
}

/// A repository of the test's own at `root`, one commit of one file: its
/// commit and its tree.
fn repository(root: &Path) -> (String, String) {
    std::fs::create_dir_all(root).expect("made");
    let git = |arguments: &[&str]| {
        let said = crate::repository::asked(root, arguments, None).expect("git agrees");
        String::from_utf8_lossy(&said).trim().to_owned()
    };
    git(&["init", "-q"]);
    std::fs::write(root.join("file"), "one\n").expect("written");
    git(&["add", "file"]);
    git(&[
        "-c",
        "user.name=test",
        "-c",
        "user.email=",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-q",
        "-m",
        "one",
    ]);
    (
        git(&["rev-parse", "HEAD"]),
        git(&["rev-parse", "HEAD^{tree}"]),
    )
}

/// The key of `part` of a commit whose tree is `tree`.
fn key_of(part: Part, tree: &str) -> Key {
    Key {
        tree: tree.to_owned(),
        ..a_key(part)
    }
}

/// A store of the test's at `store`, made as the store's account makes it.
fn made(store: &Path) {
    std::fs::create_dir_all(store).expect("made");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's store, made as the store's account makes it"
    )]
    std::fs::set_permissions(store, std::fs::Permissions::from_mode(0o755)).expect("its mode");
}

/// One request served on a pair of sockets by `builder`: what the asker
/// read, and how the unit ended.
fn served_once(request: &str, store: &Path, builder: &StandIn) -> (String, Result<Served, Error>) {
    let (asker, unit) = UnixStream::pair().expect("a pair");
    let mut writing = &asker;
    writing.write_all(request.as_bytes()).expect("asked");
    asker
        .shutdown(std::net::Shutdown::Write)
        .expect("the request's end");
    let served = serve(&unit, store, builder);
    drop(unit);
    let mut answer = String::new();
    let mut reading = &asker;
    reading.read_to_string(&mut answer).expect("answered");
    (answer, served)
}

/// What of the store's work a build left: its directories, the lock of
/// the builder not.
fn left(store: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(store.join(super::WORK))
        .expect("its work")
        .map(|entry| entry.expect("read").path())
        .filter(|path| !path.ends_with("builder.lock"))
        .collect()
}

/// Verifies: REQ-CI-6256. Technique: scenario over the unit's states --
/// a commit the asker's repository lacks, a part built and stored, built
/// again, one another marks, an entry of another tree or part, one with a
/// file beside, a build that fails, a request out of form. Oracle: the
/// ruling of 2026-12-31 10:14 -- the unit keeps only what it built itself
/// from the commit named, written once, never over one there -- and Git's
/// own name of the commit's tree.
#[test]
fn the_unit_keeps_an_entry_of_the_commit_s_own_tree_once_and_answers_every_other_asker() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let repo = scratch.path().join("repository");
    let (commit, tree) = repository(&repo);
    let store = scratch.path().join("store");
    made(&store);
    let key = key_of(Part::Tested, &tree);
    let builder = StandIn {
        entry_key: key.clone(),
        extra: false,
        fails: false,
    };
    let asking = |part: Part| {
        Request {
            part,
            commit: commit.clone(),
            checkout: repo.clone(),
        }
        .said()
    };
    let unknown = Request {
        part: Part::Set,
        commit: "0".repeat(40),
        checkout: repo.clone(),
    };
    let (answer, served) = served_once(&unknown.said(), &store, &builder);
    assert_eq!(answer, "unknown\n");
    assert_eq!(served.expect("served"), Served::Answered(Answer::Unknown));

    let mark = Request::read(&asking(Part::Tested)).expect("read").mark();
    let (answer, served) = served_once(&asking(Part::Tested), &store, &builder);
    assert_eq!(answer, format!("building {mark}\n"));
    assert_eq!(served.expect("built"), Served::Stored(key.name()));
    let entry = store.join(key.name());
    let mode = |path: &Path| std::fs::metadata(path).expect("there").permissions().mode() & 0o777;
    assert_eq!(mode(&entry), 0o555);
    assert_eq!(mode(&entry.join("atomos")), 0o555);
    assert_eq!(mode(&entry.join(RECORD)), 0o444);
    assert!(!store.join(format!("{mark}{BUILDING}")).exists());
    assert!(
        !store.join(format!("{mark}{}", super::STARTED)).exists(),
        "its start noted, and gone with its mark"
    );
    assert_eq!(left(&store), Vec::<PathBuf>::new(), "nothing of the build");
    let target = scratch.path().join("target");
    take(&store, own(), &key, &target).expect("taken as the unit stored it");

    // Asked again, as a run whose key the unit's differs from: answered as
    // stored, and nothing built again -- the builder would fail.
    let failing = StandIn {
        entry_key: key.clone(),
        extra: false,
        fails: true,
    };
    let (answer, served) = served_once(&asking(Part::Tested), &store, &failing);
    assert_eq!(answer, format!("stored {}\n", key.name()));
    assert_eq!(
        served.expect("answered"),
        Served::Answered(Answer::Stored(key.name()))
    );

    let set_mark = Request::read(&asking(Part::Set)).expect("read").mark();
    let held = super::mark(&store, &set_mark, "now")
        .expect("made")
        .expect("this test's");
    let (answer, served) = served_once(&asking(Part::Set), &store, &builder);
    assert_eq!(
        answer,
        format!("building {set_mark}\n"),
        "another builds it"
    );
    assert_eq!(
        served.expect("answered"),
        Served::Answered(Answer::Building(set_mark.clone()))
    );
    drop(held);
}

/// Verifies: REQ-CI-6256. Technique: fault injection on what the builder
/// lays -- an entry of another tree, of another part, with a file beside;
/// a build that fails; a request out of form. Oracle: the ruling of
/// 2026-12-31 10:14 and Git's own name of the commit's tree: nothing kept,
/// nothing of the builds left.
#[test]
fn the_unit_refuses_an_entry_of_another_tree_or_part_or_with_a_file_beside() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let repo = scratch.path().join("repository");
    let (commit, tree) = repository(&repo);
    let store = scratch.path().join("store");
    made(&store);
    let key = key_of(Part::Tested, &tree);
    let asking = |part: Part| {
        Request {
            part,
            commit: commit.clone(),
            checkout: repo.clone(),
        }
        .said()
    };
    for (lying, part) in [
        (key_of(Part::Set, &"0".repeat(40)), Part::Set),
        (key_of(Part::Tested, &tree), Part::Set),
    ] {
        let lying = StandIn {
            entry_key: lying,
            extra: false,
            fails: false,
        };
        let (_, served) = served_once(&asking(part), &store, &lying);
        assert!(
            matches!(&served, Err(Error::Misstated { tree: stated, .. }) if *stated == tree),
            "{served:?}"
        );
    }
    let beside = StandIn {
        entry_key: key_of(Part::Set, &tree),
        extra: true,
        fails: false,
    };
    let (_, served) = served_once(&asking(Part::Set), &store, &beside);
    assert!(matches!(&served, Err(Error::Unkept(_))), "{served:?}");
    assert!(
        !store.join(key_of(Part::Set, &tree).name()).exists(),
        "nothing stored"
    );
    let failing = StandIn {
        entry_key: key.clone(),
        extra: false,
        fails: true,
    };
    let (_, served) = served_once(&asking(Part::Set), &store, &failing);
    assert!(matches!(served, Err(Error::Sysroot)), "{served:?}");
    assert_eq!(left(&store), Vec::<PathBuf>::new(), "nothing of the builds");
    let builder = StandIn {
        entry_key: key.clone(),
        extra: false,
        fails: false,
    };
    let (answer, served) = served_once("all of it\n", &store, &builder);
    assert_eq!(answer, "");
    assert!(matches!(served, Err(Error::Request(_))), "{served:?}");
}

/// The builder's build stood in for: the files given laid in the build's
/// directory, a link among them where `link`; or it fails.
struct Laying {
    /// The files.
    files: Vec<(&'static str, &'static [u8])>,
    /// Whether a link is laid beside them.
    link: bool,
    /// Whether it fails.
    fails: bool,
}

impl super::Compiler for Laying {
    fn compiled(&self, request: &Request, work: &Path) -> Result<PathBuf, Error> {
        assert_eq!(request.part, Part::Set);
        if self.fails {
            return Err(Error::Sysroot);
        }
        let into = work.join("entry");
        std::fs::create_dir(&into).expect("made");
        for (name, bytes) in &self.files {
            std::fs::write(into.join(name), bytes).expect("written");
        }
        if self.link {
            std::os::unix::fs::symlink("/etc/passwd", into.join("linked")).expect("linked");
        }
        Ok(into)
    }
}

/// Verifies: REQ-CI-6259. Technique: scenario -- a commit fetched into a
/// build's directory beneath one holding cargo's configuration, as an
/// earlier build could have left it. Oracle: cargo(1), "Hierarchical
/// structure": cargo reads every `.cargo` above its directory, so the
/// build refuses before cargo runs; the builder's place lies in root's.
#[test]
fn a_build_beneath_cargo_s_configuration_of_another_is_refused() {
    use super::Compiler as _;
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let (commit, _) = repository(&scratch.path().join("asker"));
    let above = scratch.path().join("builds");
    let work = above.join("build-1");
    std::fs::create_dir_all(&work).expect("made");
    let deep = work.join("checkout").join("crates");
    assert_eq!(
        super::configured_above(&deep),
        super::configured_above(scratch.path()),
        "nothing of the test's own above"
    );
    std::fs::create_dir(above.join(".cargo")).expect("planted");
    assert_eq!(super::configured_above(&deep), Some(above.join(".cargo")));
    let request = Request {
        part: Part::Set,
        commit,
        checkout: scratch.path().join("asker"),
    };
    let refused = super::Commits
        .compiled(&request, &work)
        .expect_err("refused");
    assert!(
        matches!(&refused, Error::Configured(found) if *found == above.join(".cargo")),
        "{refused:?}"
    );
    assert!(
        !work.join("checkout").join("target").exists(),
        "cargo never ran"
    );
    assert_eq!(
        Path::new(super::BUILDER_PLACE).parent(),
        Some(Path::new(super::BUILDERS))
    );
}

/// Verifies: REQ-CI-6254. Technique: equivalence classes of the directories
/// above a checkout -- none of the test's own, a `.cargo` with no file, one
/// with `config.toml`, one with `config`, the cargo home's own. Oracle:
/// cargo(1), "Hierarchical structure", and finding 4 of the second review of
/// releasesetonce: cargo reads each such file with the commit's own, so a
/// key is stated only where there is none but the home's.
#[test]
fn cargo_s_configuration_above_a_checkout_but_its_home_s_is_found() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let home = scratch.path().join("home/.cargo");
    std::fs::create_dir_all(&home).expect("a cargo home");
    std::fs::write(home.join("config.toml"), super::crates_config()).expect("its own");
    let checkout = scratch.path().join("home/blocks/atomos-a");
    std::fs::create_dir_all(&checkout).expect("made");
    let outside = super::configuration_above(scratch.path(), &home);
    assert_eq!(
        super::configuration_above(&checkout, &home),
        outside,
        "the home's own configuration, and nothing of the test's"
    );
    let blocks = scratch.path().join("home/blocks/.cargo");
    std::fs::create_dir(&blocks).expect("made");
    assert_eq!(
        super::configuration_above(&checkout, &home),
        outside,
        "a directory without a file configures nothing"
    );
    std::fs::write(blocks.join("config.toml"), "[source.crates-io]\n").expect("left");
    assert_eq!(
        super::configuration_above(&checkout, &home),
        Some(blocks.join("config.toml"))
    );
    std::fs::write(blocks.join("config"), "").expect("left");
    assert_eq!(
        super::configuration_above(&checkout, &home),
        Some(blocks.join("config")),
        "the file without the extension first, as cargo reads it"
    );
}

/// Verifies: REQ-CI-6256, REQ-CI-6258. Technique: scenario of the store's
/// unit over a builder whose connection stays open after its build, as a
/// unit still stopping holds it. Oracle: finding 1 of the second review of
/// releasesetonce: the entry is stored and the mark let go at once, so the
/// askers take it; the host's one build stays the unit's until the
/// builder's connection ended.
#[test]
fn the_mark_goes_with_the_entry_kept_and_the_host_s_build_with_the_builder_s_end() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let repo = scratch.path().join("repository");
    let (commit, tree) = repository(&repo);
    let store = scratch.path().join("store");
    made(&store);
    let builds = scratch.path().join("builds");
    std::fs::create_dir(&builds).expect("made");
    let key = key_of(Part::Set, &tree);
    let writer = Writing { key: key.clone() };
    let request = Request {
        part: Part::Set,
        commit,
        checkout: repo.clone(),
    };
    let (store_side, builder_side) = UnixStream::pair().expect("a pair");
    let holding = Holding {
        given: std::sync::Mutex::new(Some(store_side)),
        laid: super::Laid {
            place: builds.clone(),
            owner: own(),
        },
    };
    let (served, heard) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (asker, unit) = UnixStream::pair().expect("a pair");
    let mut asking = &asker;
    asking.write_all(request.said().as_bytes()).expect("asked");
    std::thread::scope(|scope| {
        let builder = scope.spawn(move || {
            super::build_served(&builder_side, &builds, &writer).expect("served");
            served.send(()).expect("said");
            let _ = released.recv();
            drop(builder_side);
        });
        let serving = scope.spawn(|| serve(&unit, &store, &holding));
        // Each look taken, and the builder's unit let go, before any
        // assertion: one that fails then fails, and never leaves the scope
        // waiting on a builder held forever.
        let answered = heard.recv();
        let mark = waited(
            &store,
            &request.mark(),
            (Timeout::Answer.duration(), Timeout::Answer.duration()),
        );
        let kept = store.join(key.name()).is_dir();
        let held = std::fs::File::open(store.join(super::WORK).join("builder.lock"))
            .map(|lock| atomos_syscall_process::locked::Locked::try_exclusive(lock).is_err());
        let _ = release.send(());
        answered.expect("the build answered and copied");
        assert!(
            matches!(mark.expect("asked"), Waited::Ended | Waited::Unmarked),
            "the mark let go while the builder's unit still stops"
        );
        assert!(kept, "the entry kept first");
        assert!(
            held.expect("the host's one build"),
            "the host's one build still the unit's"
        );
        assert_eq!(
            serving.join().expect("the unit").expect("stored"),
            Served::Stored(key.name())
        );
        builder.join().expect("the builder");
    });
    drop(asker);
    let lock = std::fs::File::open(store.join(super::WORK).join("builder.lock")).expect("there");
    assert!(
        atomos_syscall_process::locked::Locked::try_exclusive(lock).is_ok(),
        "the host's one build let go once the builder's unit ended"
    );
}

/// A builder whose connection the test holds the other end of.
struct Holding {
    /// The store's end, handed to the unit once.
    given: std::sync::Mutex<Option<UnixStream>>,
    /// Where the builder lays its entries.
    laid: super::Laid,
}

impl Builder for Holding {
    fn connected(&self) -> Result<Option<UnixStream>, Error> {
        Ok(self.given.lock().expect("the stream").take())
    }

    fn built(
        &self,
        connection: Option<&UnixStream>,
        request: &Request,
        into: &Path,
    ) -> Result<(), Error> {
        super::built_on(
            connection.expect("connected"),
            request,
            into,
            Timeout::Answer.duration(),
            &self.laid,
        )
    }
}

/// Verifies: REQ-CI-6256. Technique: scenario of the store's unit and the
/// builder's over a pair of sockets -- an entry laid and copied, a build
/// that fails, an entry holding a link. Oracle: the ruling of 2026-12-31
/// 10:14: the store's unit copies into its own directory only files the
/// builder laid, and the builder's directory goes once it did.
#[test]
fn the_builder_lays_an_entry_the_store_s_unit_copies_and_its_directory_goes() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let work = scratch.path().join("builds");
    std::fs::create_dir(&work).expect("made");
    let request = Request {
        part: Part::Set,
        commit: "ab".repeat(20),
        checkout: PathBuf::from("/srv/work/tests-store/.work/build-1/commit"),
    };
    let exchanged = |laying: &Laying, into: &Path| {
        let (store_side, builder_side) = UnixStream::pair().expect("a pair");
        std::thread::scope(|scope| {
            let building = scope.spawn(|| super::build_served(&builder_side, &work, laying));
            let laid = super::Laid {
                place: work.clone(),
                owner: own(),
            };
            let built = super::built_on(
                &store_side,
                &request,
                into,
                Timeout::Answer.duration(),
                &laid,
            );
            drop(store_side);
            building.join().expect("the builder").expect("served");
            built
        })
    };
    let into = scratch.path().join("copied");
    std::fs::create_dir(&into).expect("made");
    let laying = Laying {
        files: vec![("atomos", b"the command line"), (RECORD, b"a record")],
        link: false,
        fails: false,
    };
    exchanged(&laying, &into).expect("built and copied");
    assert_eq!(
        std::fs::read(into.join("atomos")).expect("copied"),
        b"the command line"
    );
    assert_eq!(
        std::fs::read_dir(&work).expect("read").count(),
        0,
        "the builder's directory gone"
    );
    let failing = Laying {
        files: Vec::new(),
        link: false,
        fails: true,
    };
    let failed = exchanged(&failing, &scratch.path().join("none")).expect_err("failed");
    assert!(
        matches!(&failed, Error::Unbuilt(said) if said.starts_with("failed ") && said.contains("sysroot")),
        "{failed:?}"
    );
    let linked = Laying {
        files: Vec::new(),
        link: true,
        fails: false,
    };
    let into = scratch.path().join("linked");
    std::fs::create_dir(&into).expect("made");
    let refused = exchanged(&linked, &into).expect_err("a link");
    assert!(
        matches!(&refused, Error::Unkept(name) if name == "linked"),
        "{refused:?}"
    );
    assert_eq!(std::fs::read_dir(&into).expect("read").count(), 0);
}

/// The builder's unit over a pair of sockets, its build the compiler's,
/// in builds under the directory given: as the store's unit asks it.
struct OverSocket<'a, C: super::Compiler + Sync>(&'a C, &'a Path);

impl<C: super::Compiler + Sync> Builder for OverSocket<'_, C> {
    fn built(&self, _: Option<&UnixStream>, request: &Request, into: &Path) -> Result<(), Error> {
        let (store_side, builder_side) = UnixStream::pair().expect("a pair");
        std::thread::scope(|scope| {
            let building = scope.spawn(|| super::build_served(&builder_side, self.1, self.0));
            let laid = super::Laid {
                place: self.1.to_path_buf(),
                owner: own(),
            };
            let built = super::built_on(
                &store_side,
                request,
                into,
                Timeout::Answer.duration(),
                &laid,
            );
            drop(store_side);
            building.join().expect("the builder").expect("served");
            built
        })
    }
}

/// The commit's own driver stood in for, as the builder runs it: the entry
/// of `key` written into the build's directory.
struct Writing {
    /// The key the entry is of.
    key: Key,
}

impl super::Compiler for Writing {
    fn compiled(&self, _: &Request, work: &Path) -> Result<PathBuf, Error> {
        let into = work.join("entry");
        std::fs::create_dir(&into).expect("made");
        let target = work.join("checkout/target");
        written(&self.key, &built(&target, &PROGRAMS), &at(&target), &into)?;
        Ok(into)
    }
}

/// Verifies: REQ-CI-6256, REQ-CI-6259. Technique: scenario of the store's
/// unit asking the builder's over its socket -- an entry of the commit's
/// own tree, one of another tree, a store whose work another account may
/// write. Oracle: the ruling of 2026-12-31 10:14 -- what the builder laid
/// is copied, held to the tree the store's unit read itself, and kept by
/// the store's account; a place not its own trusted for nothing.
#[test]
fn the_unit_keeps_what_the_builder_laid_only_of_the_tree_it_read_itself() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let repo = scratch.path().join("repository");
    let (commit, tree) = repository(&repo);
    let store = scratch.path().join("store");
    made(&store);
    let builds = scratch.path().join("builds");
    std::fs::create_dir(&builds).expect("made");
    let asking = |part: Part| {
        Request {
            part,
            commit: commit.clone(),
            checkout: repo.clone(),
        }
        .said()
    };
    let serving = |part: Part, key: Key, store: &Path| {
        let (asker, unit) = UnixStream::pair().expect("a pair");
        let mut writing = &asker;
        writing.write_all(asking(part).as_bytes()).expect("asked");
        let writer = Writing { key };
        serve(&unit, store, &OverSocket(&writer, &builds))
    };
    let key = key_of(Part::Set, &tree);
    assert_eq!(
        serving(Part::Set, key.clone(), &store).expect("built"),
        Served::Stored(key.name())
    );
    let target = scratch.path().join("target");
    let taken = take(&store, own(), &key, &target).expect("taken");
    assert_eq!(taken.programs, 3);
    assert_eq!(
        std::fs::read_dir(&builds).expect("read").count(),
        0,
        "the builder's directory gone"
    );
    let lying = key_of(Part::Tested, &"0".repeat(40));
    let refused = serving(Part::Tested, lying.clone(), &store).expect_err("another tree");
    assert!(
        matches!(&refused, Error::Misstated { tree: read, .. } if *read == tree),
        "{refused:?}"
    );
    assert!(!store.join(lying.name()).exists(), "nothing stored");
    let open = scratch.path().join("open");
    made(&open);
    std::fs::create_dir(open.join(super::WORK)).expect("made");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own work directory opened to every account"
    )]
    std::fs::set_permissions(
        open.join(super::WORK),
        std::fs::Permissions::from_mode(0o777),
    )
    .expect("anyone may write it");
    let unowned = serving(Part::Set, key, &open).expect_err("not its own");
    assert!(
        matches!(&unowned, Error::Unowned(path) if *path == open.join(super::WORK)),
        "{unowned:?}"
    );
}

/// Verifies: REQ-CI-6258. Technique: scenario -- a run of a named commit
/// whose key the store lacks asks the unit, waits on the mark the unit
/// holds while it builds, and takes the entry; a run whose key the unit's
/// build is not of, or whose unit cannot be reached or answers nothing in
/// time, builds itself. Oracle: item 2 of the brief.
#[test]
fn a_run_asks_the_unit_waits_for_its_build_and_takes_the_entry() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let repo = scratch.path().join("repository");
    let (commit, tree) = repository(&repo);
    let store = scratch.path().join("store");
    made(&store);
    let key = key_of(Part::Set, &tree);
    let builder = StandIn {
        entry_key: key.clone(),
        extra: false,
        fails: false,
    };
    let target = scratch.path().join("target");
    let (output, kept) = Output::kept(false);
    let places = places(
        &store,
        &scratch.path().join("asked"),
        None,
        Timeout::Answer.duration(),
    );
    std::thread::scope(|scope| {
        // The unit goes on building after its answer, in a thread of its
        // own, while the run waits on its mark.
        let unit = |_: &Path, request: &Request, within: Duration| {
            let (asker, unit) = UnixStream::pair().expect("a pair");
            let (store, builder) = (&store, &builder);
            scope.spawn(move || {
                let _ = serve(&unit, store, builder);
            });
            super::asked_on(asker, request, within)
        };
        let asking = Asking {
            places: &places,
            checkout: &repo,
            target: &target,
            ask: &unit,
        };
        let provision = provided(&asking, Ok(&key), Some(&commit), &output);
        assert!(
            matches!(&provision, Provision::Taken(taken) if taken.name == key.name() && taken.programs == 3),
            "{provision:?}"
        );
        let other = key_of(Part::Tested, &tree);
        let elsewhere = provided(&asking, Ok(&other), Some(&commit), &output);
        assert!(
            matches!(&elsewhere, Provision::Built { why, .. } if why.contains("without its entry")),
            "the unit's build is not of the run's key: {elsewhere:?}"
        );
        // The set stored under the key the unit's build stated, which
        // another toolchain's run does not share: said, and built.
        let mut another = key.clone();
        another.compiler[0].push_str("-other");
        let stored = provided(&asking, Ok(&another), Some(&commit), &output);
        assert!(
            matches!(&stored, Provision::Built { why, .. } if why.contains(&key.name()) && why.contains("not the run's")),
            "{stored:?}"
        );
    });
    assert!(
        kept.status().contains("release: waiting for"),
        "{}",
        kept.status()
    );
    assert_eq!(
        std::fs::read(target.join("release/atomos")).expect("taken"),
        b"the command line"
    );

    let other = key_of(Part::Tested, &tree);
    let unserved = places_briefly(&store, &scratch.path().join("nobody"));
    let nobody = provided(
        &Asking {
            places: &unserved,
            checkout: &repo,
            target: &target,
            ask: &super::ask,
        },
        Ok(&other),
        Some(&commit),
        &output,
    );
    assert!(
        matches!(&nobody, Provision::Built { why, .. } if why.contains("could not be asked")),
        "{nobody:?}"
    );
    // Bound and never accepted: the connection is made, and nothing answers.
    let sockets = atomos_testkit::shallow::directory("ci-store-silent")
        .expect("a directory of the test's own, shallow for the socket's address");
    let silent_at = sockets.path().join("silent");
    let silent = UnixListener::bind(&silent_at).expect("bound");
    let request = Request {
        part: Part::Set,
        commit: commit.clone(),
        checkout: repo.clone(),
    };
    let unanswered = super::ask(&silent_at, &request, Duration::ZERO).expect_err("no answer");
    assert!(
        matches!(&unanswered, Error::Unread { source, .. } if source.kind() == std::io::ErrorKind::TimedOut),
        "{}",
        atomos_error::said(&unanswered)
    );
    drop(silent);
}

/// The places of a store at `store` and of a socket at `at`, waited for
/// not at all.
fn places_briefly(store: &Path, at: &Path) -> Places {
    places(store, at, None, Duration::ZERO)
}

/// Verifies: REQ-CI-6258. Technique: scenario -- a part of a commit whose
/// mark another holds past the run's deadline, and one whose unit ends
/// without its entry. Oracle: item 2 of the brief: after the deadline the
/// asker builds itself, writes nothing to the store and says so.
#[test]
fn a_run_builds_itself_after_the_deadline_or_where_the_unit_stored_nothing() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let store = scratch.path().join("store");
    made(&store);
    let key = a_key(Part::Set);
    let building = |_: &Path, request: &Request, _: Duration| -> Result<Answer, Error> {
        Ok(Answer::Building(request.mark()))
    };
    let target = scratch.path().join("target");
    let output = Output::kept(false).0;
    let named = "0123abc";
    let mark = Request {
        part: Part::Set,
        commit: named.to_owned(),
        checkout: PathBuf::from("/srv/work/blocks/a"),
    }
    .mark();
    let held = super::mark(&store, &mark, "now")
        .expect("made")
        .expect("this test's");
    let short = places_briefly(&store, &scratch.path().join("asked"));
    let asking = Asking {
        places: &short,
        checkout: Path::new("/srv/work/blocks/a"),
        target: &target,
        ask: &building,
    };
    let overran = provided(&asking, Ok(&key), Some(named), &output);
    assert!(
        matches!(&overran, Provision::Built { why, .. } if why.contains("past")),
        "{overran:?}"
    );
    drop(held);
    let ended = provided(&asking, Ok(&key), Some(named), &output);
    assert!(
        matches!(&ended, Provision::Built { why, .. } if why.contains("without its entry")),
        "{ended:?}"
    );
    let entries: Vec<_> = std::fs::read_dir(&store).expect("read").collect();
    assert_eq!(entries.len(), 0, "nothing written by the run: {entries:?}");
}

/// Verifies: REQ-CI-6258. Technique: decision table of the unit's
/// answers and of what the store then holds -- a checkout no request can
/// name, an entry stored while the run asked, one another account could
/// have written, an answer of no form, a mark that cannot be read, an entry
/// that cannot be. Oracle: item 2 of the brief -- a run takes its key's
/// entry or builds the set itself, and says which and why.
#[test]
fn every_answer_of_the_unit_is_taken_or_said_and_built() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let key = a_key(Part::Set);
    let (output, kept) = Output::kept(false);
    let asked = |case: &str, checkout: &str, answer: &dyn Fn(&Path, &Request) -> Answer| {
        let store = scratch.path().join(case);
        made(&store);
        let places = places_briefly(&store, &scratch.path().join("asked"));
        let target = scratch.path().join(format!("{case}-laid"));
        let ask = |_: &Path, request: &Request, _: Duration| -> Result<Answer, Error> {
            Ok(answer(&store, request))
        };
        let asking = Asking {
            places: &places,
            checkout: Path::new(checkout),
            target: &target,
            ask: &ask,
        };
        assert!(format!("{asking:?}").starts_with("Asking {"), "{asking:?}");
        provided(&asking, Ok(&key), Some("0123abc"), &output)
    };
    let said = |provision: &Provision| match provision {
        Provision::Built { why, .. } => why.clone(),
        Provision::Taken(taken) => format!("taken {}", taken.name),
    };
    let unasked = |_: &Path, _: &Request| -> Answer { panic!("a request no unit could read") };
    assert!(said(&asked("unspeakable", "/srv/work/a\nb", &unasked)).contains("cannot be said"));
    let stored_then = |store: &Path, _: &Request| {
        stored(store, &key, &PROGRAMS);
        Answer::Stored(key.name())
    };
    assert_eq!(
        said(&asked("stored", "/srv/work/a", &stored_then)),
        format!("taken {}", key.name())
    );
    let unowned = |store: &Path, _: &Request| {
        stored(store, &key, &PROGRAMS);
        let record = store.join(key.name()).join(RECORD);
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test's own record made writable by another"
        )]
        std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o666))
            .expect("another's to write");
        Answer::Stored(key.name())
    };
    assert!(
        said(&asked("unowned", "/srv/work/a", &unowned)).contains("is not the tests' store's own")
    );
    assert!(
        kept.status()
            .contains(&format!("release: refused {}", key.name())),
        "{}",
        kept.status()
    );
    let unknown = |_: &Path, _: &Request| Answer::Unknown;
    assert!(said(&asked("unknown", "/srv/work/a", &unknown)).contains("answered"));
    // The mark a directory: opened, and unreadable as one.
    let unreadable = |store: &Path, request: &Request| {
        std::fs::create_dir(store.join(format!("{}{BUILDING}", request.mark()))).expect("made");
        Answer::Building(request.mark())
    };
    assert!(said(&asked("unreadable", "/srv/work/a", &unreadable)).contains(BUILDING));
    // An entry without its record, left once the mark went.
    let recordless = |store: &Path, request: &Request| {
        std::fs::create_dir(store.join(key.name())).expect("made");
        Answer::Building(request.mark())
    };
    assert!(said(&asked("recordless", "/srv/work/a", &recordless)).contains(RECORD));
    for case in ["stored", "unowned"] {
        writable_again(&scratch.path().join(case).join(key.name()));
    }
}

/// Verifies: REQ-CI-6259. Technique: the store's modes as its account
/// leaves them, a store whose modes let others write, a store of another
/// account's, a machine without the account. Oracle: the ruling of
/// 2026-12-31 10:14 -- only the store's account writes it; the check's own
/// write, refused or not.
#[test]
fn the_check_finds_the_store_written_by_its_account_alone_and_says_every_other_place() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let store = scratch.path().join("store");
    let key = a_key(Part::Set);
    stored(&store, &key, &PROGRAMS);
    made(&store.join(super::WORK));
    // Written by this account, the test's: the store itself, its entry not.
    assert_eq!(
        writable(&store).expect("checked"),
        std::slice::from_ref(&store)
    );
    let output = Output::kept(false).0;
    assert!(matches!(
        super::checked(&output, &store, Some(own())),
        Err(Error::Unwritten { .. })
    ));
    assert!(matches!(
        super::checked(&output, &store, None),
        Err(Error::Unread { .. })
    ));
    assert!(matches!(
        super::checked(&output, &store, Some(own() + 1)),
        Err(Error::Unowned(path)) if path == store
    ));
    assert_eq!(
        super::unowned(&store, own()).expect("read"),
        Vec::<PathBuf>::new()
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own store made read-only, as the account that checks it finds it"
    )]
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o555)).expect("read-only");
    let (output, kept) = Output::kept(false);
    // Root writes whatever the modes say: the check is an account's.
    if own() != 0 {
        assert_eq!(writable(&store).expect("checked"), Vec::<PathBuf>::new());
        super::checked(&output, &store, Some(own())).expect("nobody but its account");
        assert!(kept.status().contains(ACCOUNT), "{}", kept.status());
    }
    writable_again(&store);
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own entry opened to every account"
    )]
    std::fs::set_permissions(
        store.join(key.name()),
        std::fs::Permissions::from_mode(0o775),
    )
    .expect("a group may write it");
    assert_eq!(
        super::unowned(&store, own()).expect("read"),
        [store.join(key.name())]
    );
    assert!(matches!(
        writable(&scratch.path().join("none")),
        Err(Error::Unread { .. })
    ));
}

/// Verifies: REQ-CI-6259. Technique: the units `ci/host-setup.sh` writes,
/// read line by line. Oracle: systemd.socket(5) and systemd.service(5): one
/// service a connection, its standard input and output the socket; the
/// store's run as its account, asked by every account; the builder's run
/// as another, asked by the store's account alone, in a directory root
/// makes anew before each build and removes after it.
#[test]
fn the_units_run_the_store_s_requests_and_its_builds_as_two_accounts() {
    let script = std::fs::read_to_string(HOST_SETUP).expect("read");
    let quoted = |line: &str| {
        script.contains(&format!("'{line}'")) || script.contains(&format!("\"{line}\""))
    };
    for line in [
        format!("ListenStream={ASKED_AT}"),
        format!("ListenStream={}", super::BUILDER_AT),
        "SocketMode=0666".to_owned(),
        "SocketMode=0600".to_owned(),
        "Accept=yes".to_owned(),
        "StandardInput=socket".to_owned(),
        "StandardOutput=socket".to_owned(),
        "PrivateTmp=yes".to_owned(),
        "RemoveIPC=yes".to_owned(),
        "MaxConnections=1".to_owned(),
        "KillMode=control-group".to_owned(),
        "TimeoutStopSec=5s".to_owned(),
        "ExecStart=$driver __store run".to_owned(),
        "ExecStart=$driver __store build".to_owned(),
        format!("d {} 0755 $store $store -", super::PLACE),
        format!("d {} 0755 root root -", super::BUILDERS),
        format!(
            "ExecStartPre=+/usr/bin/rm -rf --one-file-system {}",
            super::BUILDER_PLACE
        ),
        format!(
            "ExecStartPre=+/usr/bin/install -d -o $builder -g $builder -m 0755 {}",
            super::BUILDER_PLACE
        ),
        format!(
            "ExecStopPost=+/usr/bin/rm -rf --one-file-system {}",
            super::BUILDER_PLACE
        ),
    ] {
        assert!(quoted(&line), "{line}");
    }
    for account in [
        format!("store={ACCOUNT}"),
        format!("builder={}", super::BUILDER),
    ] {
        assert!(script.contains(&account), "{account}");
    }
    // Each socket asked by its own: the builder's by the store's account.
    assert_eq!(script.matches("\"SocketUser=$store\"").count(), 2);
    assert!(quoted("User=$builder") && quoted("User=$store"));
    // The builder has no home that outlives a build, and builds at the
    // niceness of the runs it builds for.
    assert!(script.contains("--no-create-home --home-dir /nonexistent"));
    assert!(quoted("Nice=0"));
}

/// Verifies: REQ-CI-6259. Technique: the command run where its work fails
/// at once. Oracle: its status, and the error said.
#[test]
fn release_store_fails_with_its_error_said() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let (output, kept) = Output::kept(false);
    assert_eq!(
        super::main(&output, scratch.path(), &Command::Key(Part::Set)),
        std::process::ExitCode::FAILURE
    );
    assert!(kept.status().contains("error:"), "{}", kept.status());
    assert!(
        super::crates_config().contains(&format!("directory = \"{}\"", super::CRATES)),
        "crates.io's crates from the host's crate store"
    );
}

/// Verifies: REQ-CI-6254. Technique: the sysroot's pins of a checkout with
/// none, and of one whose pins' place is a file. Oracle: specification.
#[test]
fn a_checkout_without_a_sysroot_has_no_pins_in_its_key() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    assert_eq!(super::pins(scratch.path()).expect("none"), []);
    let place = scratch.path().join(crate::sysroot::PINS);
    std::fs::create_dir_all(place.parent().expect("a directory")).expect("made");
    std::fs::write(&place, "a file").expect("written");
    assert!(matches!(
        super::pins(scratch.path()),
        Err(Error::Unread { .. })
    ));
}

/// Verifies: REQ-CI-6256. Technique: fault injection on an entry the
/// builder laid -- its record cut short, its sums changed, a program left
/// out of its record, a program's bytes changed, its directory unlistable.
/// Oracle: the record's and the sums' grammar: the store keeps only an
/// entry whose every file is its record's.
#[test]
fn an_entry_whose_files_are_not_its_record_s_is_kept_by_no_store() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let key = a_key(Part::Set);
    let request = Request {
        part: Part::Set,
        commit: "0123abc".to_owned(),
        checkout: PathBuf::from("/srv/work/a"),
    };
    let verified = |case: &str, change: &dyn Fn(&Path)| {
        let store = scratch.path().join(case);
        stored(&store, &key, &PROGRAMS);
        let into = store.join(key.name());
        writable_again(&into);
        change(&into);
        let verified = super::verified(&into, &request, &key.tree);
        writable_again(&into);
        verified
    };
    let rewritten = |path: &Path, change: &dyn Fn(Vec<u8>) -> Vec<u8>| {
        let bytes = std::fs::read(path).expect("read");
        std::fs::remove_file(path).expect("removed");
        std::fs::write(path, change(bytes)).expect("written");
    };
    let (name, _) = verified("whole", &|_| {}).expect("its record's");
    assert_eq!(name, key.name());
    let unkept = |case: &str, change: &dyn Fn(&Path), file: &str| {
        let refused = verified(case, change);
        assert!(
            matches!(&refused, Err(Error::Unkept(named)) if named == file),
            "{case}: {refused:?}"
        );
    };
    unkept(
        "cut",
        &|into| {
            rewritten(&into.join(RECORD), &|bytes| {
                bytes[..=bytes
                    .iter()
                    .position(|byte| *byte == b'\n')
                    .expect("a line")]
                    .to_vec()
            });
        },
        RECORD,
    );
    unkept(
        "sums",
        &|into| rewritten(&into.join(SUMS), &|bytes| [bytes, b"\n".to_vec()].concat()),
        SUMS,
    );
    unkept(
        "unplaced",
        &|into| {
            rewritten(&into.join(RECORD), &|bytes| {
                let text = String::from_utf8(bytes).expect("text");
                let kept: Vec<&str> = text
                    .lines()
                    .filter(|line| !line.ends_with(" atomos"))
                    .collect();
                format!("{}\n", kept.join("\n")).into_bytes()
            });
        },
        SUMS,
    );
    unkept(
        "program",
        &|into| rewritten(&into.join("atomos"), &|_| b"another command line".to_vec()),
        "atomos",
    );
    if own() != 0 {
        let unlistable = verified("unlistable", &|into| {
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the directory the test's stand-in laid made unlistable"
            )]
            std::fs::set_permissions(into, std::fs::Permissions::from_mode(0o311)).expect("set");
        });
        assert!(
            matches!(&unlistable, Err(Error::Unread { .. })),
            "{unlistable:?}"
        );
    }
}

/// Verifies: REQ-CI-6256. Technique: scenario -- an entry moved into a
/// store that holds its key already, as another commit of the same tree
/// stored it, and into one whose name a file takes. Oracle: the ruling of
/// 2026-12-31 10:14 -- an entry is written once, never over one there.
#[test]
fn an_entry_is_kept_once_and_never_over_what_holds_its_name() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let key = a_key(Part::Set);
    let request = Request {
        part: Part::Set,
        commit: "0123abc".to_owned(),
        checkout: PathBuf::from("/srv/work/a"),
    };
    let name = request.mark();
    let built = |case: &str| {
        let built = scratch.path().join(format!("{case}-built"));
        stored(&built, &key, &PROGRAMS);
        let into = built.join(key.name());
        writable_again(&into);
        into
    };
    let store = scratch.path().join("store");
    stored(&store, &key, &PROGRAMS);
    let into = built("again");
    let kept = super::kept_entry(&store, (&request, &key.tree, &name), &into);
    assert_eq!(kept.expect("kept before"), key.name());
    assert_eq!(
        std::fs::read_to_string(store.join(format!("{name}{}", super::STORED))).expect("noted"),
        format!("{}\n", key.name())
    );
    let taken = scratch.path().join("taken");
    made(&taken);
    std::fs::write(taken.join(key.name()), "a file").expect("in the way");
    let into = built("taken");
    let refused = super::kept_entry(&taken, (&request, &key.tree, &name), &into);
    assert!(
        matches!(&refused, Err(Error::Unwritten { .. })),
        "{refused:?}"
    );
    writable_again(&store.join(key.name()));
    writable_again(&into);
}

/// Verifies: REQ-CI-6258. Technique: decision table of a wait for the
/// host's one build. Oracle: specification -- a build queued past its time
/// is said as such; any other failure of the wait as the kernel said it.
#[test]
fn a_build_queued_past_its_time_is_said_so() {
    use atomos_syscall_process::locked::Unwaited;
    let lock = Path::new("/srv/work/tests-store/work/builder.lock");
    let held = super::unqueued(lock)(Unwaited::Held(tempfile::tempfile().expect("a file")));
    assert!(
        matches!(&held, Error::Unread { path, source } if path == lock && source.kind() == std::io::ErrorKind::TimedOut),
        "{held:?}"
    );
    let failed = super::unqueued(lock)(Unwaited::Failed(std::io::Error::from(
        std::io::ErrorKind::PermissionDenied,
    )));
    assert!(
        matches!(&failed, Error::Unread { source, .. } if source.kind() == std::io::ErrorKind::PermissionDenied),
        "{failed:?}"
    );
}

/// `open(2)`'s `O_PATH`: a descriptor of the path alone, which `flock(2)`
/// refuses.
const O_PATH: i32 = 0o10_000_000;

/// Verifies: REQ-CI-6258. Technique: fault injection -- a mark whose lock
/// the kernel refuses, waited for and tried. Oracle: flock(2): a descriptor
/// of the path alone is refused; neither reads it as ended or as another's.
#[test]
fn a_mark_whose_lock_is_refused_is_no_end_of_its_build() {
    use std::os::unix::fs::OpenOptionsExt as _;

    use atomos_syscall_process::locked::Untaken;
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let path_only = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_PATH)
        .open(scratch.path())
        .expect("opened");
    assert!(super::waited_on(path_only, Instant::now()).is_err());
    // A mark's lock tried, not waited for: another's is none, one the
    // kernel refused an error.
    let held = super::unheld(Err(Untaken::Held(tempfile::tempfile().expect("a file"))));
    assert!(held.expect("asked").is_none());
    let refused = super::unheld(Err(Untaken::Failed(std::io::Error::from(
        std::io::ErrorKind::PermissionDenied,
    ))));
    assert!(refused.is_err());
}

/// Verifies: REQ-CI-6258. Technique: state transition -- a mark its
/// builder left, locked by no unit. Oracle: flock(2): a mark no unit holds
/// is a build ended, and the asker takes or builds at once.
#[test]
fn a_mark_no_unit_holds_is_a_build_ended() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let name = "ef".repeat(32);
    std::fs::write(
        scratch.path().join(format!("{name}{BUILDING}")),
        "2026-12-31T00:00:00Z\n",
    )
    .expect("left");
    let ended = waited(scratch.path(), &name, (Duration::ZERO, Duration::ZERO));
    assert!(matches!(ended, Ok(Waited::Ended)), "{ended:?}");
}

/// Verifies: REQ-CI-6256. Technique: scenario -- `run` as its unit runs
/// it, for a commit the asker's repository lacks and one it holds. Oracle:
/// specification -- the unit says what came of each request.
#[test]
fn the_store_s_unit_says_what_came_of_each_request() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let repo = scratch.path().join("repository");
    let (commit, tree) = repository(&repo);
    let store = scratch.path().join("store");
    made(&store);
    let key = key_of(Part::Set, &tree);
    let builder = StandIn {
        entry_key: key.clone(),
        extra: false,
        fails: false,
    };
    let (output, kept) = Output::kept(false);
    for commit in ["0".repeat(40), commit] {
        let request = Request {
            part: Part::Set,
            commit,
            checkout: repo.clone(),
        };
        let (asker, unit) = UnixStream::pair().expect("a pair");
        let mut writing = &asker;
        writing.write_all(request.said().as_bytes()).expect("asked");
        asker
            .shutdown(std::net::Shutdown::Write)
            .expect("the request's end");
        super::served(&output, &unit, &store, &builder).expect("served");
    }
    let status = kept.status();
    assert!(status.contains("answered unknown"), "{status}");
    assert!(
        status.contains(&format!("stored {}", key.name())),
        "{status}"
    );
    writable_again(&store.join(key.name()));
}

/// Names which entry point [`the_store_s_entry_point_as_its_unit_runs_it`]
/// runs, where this test program is started for it.
const ENTRY_POINT: &str = "RELEASE_STORE_ENTRY_POINT";

/// No test of its own: where this program is started for it, `__store
/// run` or `build` as its unit runs it, this process's standard input the
/// connection, and its status said.
#[test]
fn the_store_s_entry_point_as_its_unit_runs_it() {
    let Some(command) = std::env::var_os(ENTRY_POINT) else {
        return;
    };
    let command = if command == "run" {
        Command::Run
    } else {
        Command::Build
    };
    let output = Output::kept(false).0;
    let status = super::main(&output, Path::new("/"), &command);
    println!("failed: {}", status == std::process::ExitCode::FAILURE);
}

/// Verifies: REQ-CI-6256. Technique: scenario -- the store's two entry
/// points started as their units start them, a standard input that holds
/// no request. Oracle: systemd.socket(5)'s `Accept=yes`: the connection is
/// the process's standard input; what reads no request there fails.
#[test]
fn the_units_entry_points_read_their_connection_on_standard_input() {
    let own = std::env::current_exe().expect("this test's program");
    for command in ["run", "build"] {
        let said = crate::process::Program::new(&own)
            .args([
                "release::store::tests::the_store_s_entry_point_as_its_unit_runs_it",
                "--exact",
                "--nocapture",
            ])
            .env(ENTRY_POINT, command)
            .input(Vec::new())
            .output(Timeout::Answer.duration())
            .expect("started");
        let told = String::from_utf8_lossy(&said.output);
        assert!(said.exit.success(), "{command}: {told}");
        assert!(told.contains("failed: true"), "{command}: {told}");
    }
}

/// The neutral paths, as the checkout this crate is in holds them
/// ([`crate::release::programs::PLACES`]).
const NEUTRAL: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/atomos-engine/data/release-paths"
);

/// The files of a workspace of [`the_store_s_write_builds_each_part_of_its_checkout_into_an_entry`]
/// at `root` of the packages `members`, each `(name, manifest's rest)`.
fn workspace(root: &Path, members: &[(&str, &str)]) {
    let listed: Vec<String> = members
        .iter()
        .map(|(name, _)| format!("\"crates/{name}\""))
        .collect();
    let locked: Vec<String> = members
        .iter()
        .map(|(name, _)| format!("\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n"))
        .collect();
    let mut files = vec![
        (
            "Cargo.toml".to_owned(),
            format!(
                "[workspace]\nmembers = [{}]\nresolver = \"3\"\n",
                listed.join(", ")
            ),
        ),
        (
            "Cargo.lock".to_owned(),
            format!("version = 4\n{}", locked.concat()),
        ),
    ];
    for (name, rest) in members {
        files.push((
            format!("crates/{name}/Cargo.toml"),
            format!(
                "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n{rest}"
            ),
        ));
        files.push((
            format!("crates/{name}/src/main.rs"),
            "fn main() {}\n".to_owned(),
        ));
    }
    for (file, text) in files {
        let path = root.join(file);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(&path, text).expect("written");
    }
}

/// Verifies: REQ-CI-6256. Technique: scenario on a repository of the
/// test's own: a workspace of no command line, then one of the command
/// line, the release's tool and a package its programs' table names
/// tested, its revision a stand-in's; then a sysroot declared. Oracle:
/// specification -- `__store write` builds the part of its checkout
/// by the release's one entry point and writes the entry of its key, the
/// release's tools left out, said as built; a set it cannot choose, or a
/// sysroot it cannot lay, is no entry.
#[test]
fn the_store_s_write_builds_each_part_of_its_checkout_into_an_entry() {
    let scratch = tempfile::tempdir().expect("a directory of the test's own");
    let root = scratch.path().join("checkout");
    let tested = [("stand-in", "")];
    workspace(&root, &tested);
    for (file, text) in [
        (
            crate::release::set::TABLE,
            "stand-in\tstand-in\tusr/libexec/atomos\trelease\ttested\n",
        ),
        (
            "ci/revision.py",
            "print('ATOMOS_COMMIT=0123abc')\nprint('ATOMOS_COMMIT_DATE=2026-12-31')\n",
        ),
    ] {
        let path = root.join(file);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(&path, text).expect("written");
    }
    let places = root.join(crate::release::programs::PLACES);
    std::fs::create_dir_all(places.parent().expect("a directory")).expect("made");
    std::fs::copy(NEUTRAL, &places).expect("the neutral paths");
    std::fs::copy(TOOLS, root.join(atomos_conformance::tools::LIST)).expect("the list of tools");
    crate::repository::asked(&root, &["init", "-q"], None).expect("git agrees");
    // A machine without dpkg's status states no key: said, not guessed.
    if Machine::this(&root).is_err() {
        return;
    }
    let (output, kept) = Output::kept(false);
    let write = |part: Part, into: &str| {
        let into = scratch.path().join(into);
        std::fs::create_dir(&into).expect("made");
        let status = super::main(&output, &root, &Command::Write(part, into.clone()));
        (status, into)
    };
    let (status, _) = write(Part::Set, "no command line");
    assert_eq!(status, std::process::ExitCode::FAILURE, "{}", kept.status());
    workspace(
        &root,
        &[
            ("atomos-cli", ""),
            (
                "the-tool",
                "\n[package.metadata.atomos]\nhost = \"release-tool\"\n",
            ),
            tested[0],
        ],
    );
    let (status, into) = write(Part::Tested, "tested");
    assert_eq!(status, std::process::ExitCode::SUCCESS, "{}", kept.status());
    assert!(into.join("stand-in").is_file(), "the program kept");
    assert!(into.join(RECORD).is_file() && into.join(SUMS).is_file());
    let (status, into) = write(Part::Set, "set");
    assert_eq!(status, std::process::ExitCode::SUCCESS, "{}", kept.status());
    assert!(into.join("atomos-cli").is_file(), "the command line kept");
    assert!(!into.join("the-tool").exists(), "no tool in an entry");
    assert!(
        kept.status().contains("release: built "),
        "{}",
        kept.status()
    );
    // A sysroot declared, which this checkout cannot lay.
    let pins = root.join(crate::sysroot::PINS);
    std::fs::create_dir_all(&pins).expect("made");
    std::fs::write(pins.join("openzfs.pin"), "component openzfs 2.4.5\n").expect("a pin");
    let (status, _) = write(Part::Set, "no sysroot");
    assert_eq!(status, std::process::ExitCode::FAILURE, "{}", kept.status());
}
