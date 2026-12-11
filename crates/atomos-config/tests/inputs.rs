// SPDX-License-Identifier: Apache-2.0

//! Level three of the check step: the inputs the configuration names.
//!
//! These tests write real files, because that is the whole point of the level:
//! it is the only part that looks at the machine rather than at the text.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use atomos_config::error::Error;
use atomos_config::{inputs, read};

/// A directory of its own per test, so they can run in parallel.
struct Workspace(tempfile::TempDir);

impl Workspace {
    fn new(name: &str) -> Self {
        Self(
            tempfile::Builder::new()
                .prefix(&format!("atomos-inputs-{name}-"))
                .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .expect("a directory of the test's own"),
        )
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    fn write(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.path().join(name);
        fs::write(&path, contents).expect("write fixture");
        path
    }

    fn config(&self, body: &str) -> PathBuf {
        self.write("gw.yaml", body)
    }

    /// Write a configuration and require the input check to pass it.
    fn accepts(&self, body: &str) {
        let path = self.config(body);
        check(&path).unwrap_or_else(|error| panic!("should be accepted:\n{error}"));
    }
}

fn check(config_path: &Path) -> Result<(), Error> {
    let source = fs::read_to_string(config_path).expect("read config");
    let display = config_path.display().to_string();
    let config = read(&display, &source).expect("levels one and two must pass first");
    inputs::check(&config, config_path)
}

fn expect_invalid_inputs(config_path: &Path) -> atomos_config::error::Invalid {
    match check(config_path) {
        Err(Error::Invalid(invalid)) => *invalid,
        Err(other) => panic!("expected an input error, got: {other}"),
        Ok(()) => panic!("expected the inputs to be rejected"),
    }
}

#[test]
fn a_source_that_is_there_passes() {
    let ws = Workspace::new("present");
    ws.write("motd", "hello\n");
    let config = ws.config("name: gw\nfiles:\n  - from: ./motd\n    to: /etc/motd\n");
    check(&config).expect("the source exists");
}

#[test]
fn a_missing_source_fails_at_the_line_it_was_written_on() {
    let ws = Workspace::new("missing");
    let config = ws.config("name: gw\nfiles:\n  - from: ./mtod\n    to: /etc/motd\n");
    let invalid = expect_invalid_inputs(&config);
    assert_eq!(invalid.field, "files.from");
    assert_eq!(invalid.location.line, 3);
    assert!(
        invalid.remedy.contains("the build has not started"),
        "{}",
        invalid.remedy
    );
}

#[test]
fn the_resolved_path_reads_cleanly() {
    // `./motd` resolves to `<dir>/motd`, not `<dir>/./motd`: the path goes
    // into an error message and the second reads like a bug in the tool.
    let ws = Workspace::new("clean");
    let config = ws.config("name: gw\nfiles:\n  - from: ./nope\n    to: /etc/motd\n");
    let invalid = expect_invalid_inputs(&config);
    assert!(!invalid.found.contains("/./"), "{}", invalid.found);
}

#[test]
fn a_directory_is_not_a_file_unless_the_copy_says_so() {
    let ws = Workspace::new("dir");
    fs::create_dir(ws.path().join("stuff")).expect("create dir");
    let config = ws.config("name: gw\nfiles:\n  - from: ./stuff\n    to: /etc/stuff\n");
    let invalid = expect_invalid_inputs(&config);
    assert_eq!(
        invalid.problem,
        "the source is a directory and the copy is not recursive"
    );
    assert!(
        invalid.remedy.contains("one file into a thousand"),
        "the message must say why this is not inferred: {}",
        invalid.remedy
    );
}

#[test]
fn a_recursive_copy_of_a_directory_is_accepted() {
    let ws = Workspace::new("tree");
    fs::create_dir_all(ws.path().join("stuff/deeper")).expect("create dirs");
    fs::write(ws.path().join("stuff/a"), "one").expect("write");
    fs::write(ws.path().join("stuff/deeper/b"), "two").expect("write");
    ws.accepts(
        "name: gw\nfiles:\n  - from: ./stuff\n    to: /etc/stuff\n    \
         recursive: true\n    dot_files: false\n",
    );
}

#[test]
fn a_recursive_copy_of_something_that_is_not_a_directory_is_refused() {
    let ws = Workspace::new("not-a-tree");
    fs::write(ws.path().join("one"), "x").expect("write");
    let invalid = expect_invalid_inputs(&ws.config(
        "name: gw\nfiles:\n  - from: ./one\n    to: /etc/one\n    \
         recursive: true\n    dot_files: true\n",
    ));
    assert_eq!(
        invalid.problem,
        "a recursive copy of something that is not a directory"
    );
}

#[test]
fn a_privilege_bit_buried_in_a_tree_is_refused_too() {
    // On its own it is visible in the configuration's one source path. In a
    // tree nobody reading the file can see how many files the copy covers,
    // which makes it worse rather than the same.
    let ws = Workspace::new("tree-setuid");
    fs::create_dir_all(ws.path().join("stuff/bin")).expect("create dirs");
    let buried = ws.path().join("stuff/bin/helper");
    fs::write(&buried, "x").expect("write");
    fs::set_permissions(&buried, fs::Permissions::from_mode(0o4755)).expect("chmod");

    let invalid = expect_invalid_inputs(&ws.config(
        "name: gw\nfiles:\n  - from: ./stuff\n    to: /etc/stuff\n    \
         recursive: true\n    dot_files: false\n",
    ));
    assert!(
        invalid.problem.contains("setuid or setgid"),
        "{}",
        invalid.problem
    );
    // Which file, and its permissions as `chmod` takes them: nothing of the
    // file's type around them.
    assert!(
        invalid.found.ends_with("helper is mode 4755"),
        "{}",
        invalid.found
    );
}

#[test]
fn a_tree_that_would_land_where_the_hardening_lives_is_refused() {
    // Q-099: the copy's own place is checked with the file; a file deep in a
    // tree landing in sshd's directory is the same switch, out of sight -- and
    // a file of the same name somewhere harmless is not.
    let ws = Workspace::new("tree-hardening");
    fs::create_dir_all(ws.path().join("etc/ssh/sshd_config.d")).expect("create dirs");
    fs::create_dir_all(ws.path().join("srv/sshd_config.d")).expect("create dirs");
    fs::write(ws.path().join("etc/ssh/sshd_config.d/00-mine.conf"), "x").expect("write");
    fs::write(ws.path().join("srv/sshd_config.d/00-mine.conf"), "x").expect("write");

    let invalid = expect_invalid_inputs(&ws.config(
        "name: gw\nfiles:\n  - from: ./etc\n    to: /etc\n    \
         recursive: true\n    dot_files: false\n",
    ));
    assert_eq!(invalid.field, "files.from");
    assert!(
        invalid
            .found
            .ends_with("would land at /etc/ssh/sshd_config.d"),
        "{}",
        invalid.found
    );
    assert!(invalid.remedy.contains("`ssh`"), "{}", invalid.remedy);

    ws.accepts(
        "name: gw\nfiles:\n  - from: ./srv\n    to: /srv\n    \
         recursive: true\n    dot_files: false\n",
    );
}

#[test]
fn a_dot_file_the_copy_excludes_is_not_looked_at() {
    // The answer decides what the copy covers, so it has to decide what the
    // check covers too -- otherwise a tree is refused for a file that was
    // never going to be copied.
    let ws = Workspace::new("tree-dot");
    fs::create_dir_all(ws.path().join("stuff")).expect("create dirs");
    let hidden = ws.path().join("stuff/.helper");
    fs::write(&hidden, "x").expect("write");
    fs::set_permissions(&hidden, fs::Permissions::from_mode(0o4755)).expect("chmod");

    let body = "name: gw\nfiles:\n  - from: ./stuff\n    to: /etc/stuff\n    \
                recursive: true\n    dot_files: ";
    ws.accepts(&format!("{body}false\n"));
    let invalid = expect_invalid_inputs(&ws.config(&format!("{body}true\n")));
    assert!(invalid.found.contains(".helper"), "{}", invalid.found);
}

#[test]
fn an_inherited_setuid_bit_is_refused() {
    // The one case where the inherited default is dangerous: the bit would
    // reach the image without appearing anywhere in the configuration.
    let ws = Workspace::new("setuid");
    let tool = ws.write("tool", "#!/bin/sh\n");
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o4755)).expect("chmod");
    let config = ws.config("name: gw\nfiles:\n  - from: ./tool\n    to: /usr/bin/tool\n");
    let invalid = expect_invalid_inputs(&config);
    assert!(invalid.problem.contains("setuid"), "{}", invalid.problem);
    assert!(invalid.found.contains("4755"), "{}", invalid.found);
}

#[test]
fn an_inherited_setgid_bit_is_refused_too() {
    let ws = Workspace::new("setgid");
    let tool = ws.write("tool", "x");
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o2755)).expect("chmod");
    let config = ws.config("name: gw\nfiles:\n  - from: ./tool\n    to: /usr/bin/tool\n");
    let invalid = expect_invalid_inputs(&config);
    assert!(invalid.problem.contains("setgid"), "{}", invalid.problem);
}

#[test]
fn writing_the_mode_out_makes_the_setuid_bit_acceptable() {
    // An explicit bit is visible and reviewable. That is the whole difference.
    let ws = Workspace::new("explicit");
    let tool = ws.write("tool", "x");
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o4755)).expect("chmod");
    let config = ws.config(
        "name: gw\nfiles:\n  - from: ./tool\n    to: /usr/bin/tool\n    mode: \"rwsr-xr-x\"\n",
    );
    check(&config).expect("an explicit setuid mode is permitted");
}

#[test]
fn an_ordinary_mode_on_an_ordinary_source_passes() {
    let ws = Workspace::new("ordinary");
    let file = ws.write("app.conf", "key = value\n");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).expect("chmod");
    let config = ws.config(
        "name: gw\nfiles:\n  - from: ./app.conf\n    to: /etc/app.conf\n    mode: \"0600\"\n",
    );
    check(&config).expect("nothing to object to");
}

#[test]
fn an_absolute_source_is_taken_as_written() {
    // Relative sources resolve against the configuration's directory; an
    // absolute one is not joined to anything.
    let ws = Workspace::new("absolute");
    let file = ws.write("shared.conf", "x");
    let config = ws.config(&format!(
        "name: gw\nfiles:\n  - from: {}\n    to: /etc/shared.conf\n",
        file.display()
    ));
    check(&config).expect("an absolute source resolves to itself");
}

#[test]
fn an_absolute_source_that_is_missing_is_reported_as_written() {
    let ws = Workspace::new("absolute-missing");
    let config =
        ws.config("name: gw\nfiles:\n  - from: /nonexistent/atomos/shared.conf\n    to: /etc/x\n");
    let invalid = expect_invalid_inputs(&config);
    assert!(
        invalid.found.starts_with("/nonexistent/atomos/shared.conf"),
        "the path is not joined to the config directory: {}",
        invalid.found
    );
}

#[test]
fn a_directory_in_the_tree_that_cannot_be_read_is_refused() {
    // The build copies what it can see. A directory it cannot read would
    // become an empty one in the image, which is a worse answer than this.
    let ws = Workspace::new("tree-unreadable");
    let closed = ws.path().join("stuff/closed");
    fs::create_dir_all(&closed).expect("create dirs");
    fs::write(closed.join("inside"), "x").expect("write");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).expect("chmod");

    let invalid = expect_invalid_inputs(&ws.config(
        "name: gw\nfiles:\n  - from: ./stuff\n    to: /etc/stuff\n    \
         recursive: true\n    dot_files: false\n",
    ));

    // Put it back, or the workspace cannot be removed afterwards.
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).expect("chmod back");

    assert_eq!(invalid.problem, "something inside the tree cannot be read");
    assert!(invalid.found.contains("closed"), "{}", invalid.found);
    assert!(
        invalid.remedy.contains("empty directory"),
        "the message must say what the alternative would have been: {}",
        invalid.remedy
    );
}

#[test]
fn a_directory_in_the_tree_that_can_be_listed_but_not_entered_is_refused() {
    // Read without search: its names can be listed, but nothing in it can be
    // looked at, and the file it names is the one the message names.
    let ws = Workspace::new("tree-unsearchable");
    let listed = ws.path().join("stuff/listed");
    fs::create_dir_all(&listed).expect("create dirs");
    fs::write(listed.join("inside"), "x").expect("write");
    fs::set_permissions(&listed, fs::Permissions::from_mode(0o444)).expect("chmod");

    let invalid = expect_invalid_inputs(&ws.config(
        "name: gw\nfiles:\n  - from: ./stuff\n    to: /etc/stuff\n    \
         recursive: true\n    dot_files: false\n",
    ));

    // Put it back, or the workspace cannot be removed afterwards.
    fs::set_permissions(&listed, fs::Permissions::from_mode(0o755)).expect("chmod back");

    assert_eq!(invalid.problem, "something inside the tree cannot be read");
    assert!(invalid.found.contains("listed/inside"), "{}", invalid.found);
}
