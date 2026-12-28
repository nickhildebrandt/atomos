// SPDX-License-Identifier: Apache-2.0

//! Level three of the check step: the inputs the configuration names.
//!
//! These tests write real files, because that is the whole point of the level:
//! it is the only part that looks at the machine rather than at the text.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use atomos_config::error::Error;
use atomos_config::inputs;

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
        self.write("gw.atomos.yaml", body)
    }

    /// Write a configuration and require the input check to pass it.
    fn passes(&self, body: &str) {
        let path = self.config(body);
        check(&path)
            .unwrap_or_else(|error| panic!("should be accepted:\n{}", atomos_error::said(&error)));
    }
}

fn check(config_path: &Path) -> Result<(), Error> {
    let source = fs::read_to_string(config_path).expect("read config");
    let display = config_path.display().to_string();
    let config = atomos_config::recommended::alone(&display, "gw", &source)
        .expect("levels one and two must pass first");
    inputs::check(&config, config_path, None)
}

fn expect_invalid_inputs(config_path: &Path) -> atomos_config::error::Invalid {
    match check(config_path) {
        Err(Error::Invalid(invalid)) => *invalid,
        Err(other) => panic!(
            "expected an input error, got: {}",
            atomos_error::said(&other)
        ),
        Ok(()) => panic!("expected the inputs to be rejected"),
    }
}

#[test]
fn a_source_that_is_there_passes() {
    let ws = Workspace::new("present");
    ws.write("motd", "hello\n");
    let config = ws.config("files:\n  - from: ./motd\n    to: /etc/motd\n");
    check(&config).expect("the source exists");
}

#[test]
fn a_missing_source_fails_at_the_line_it_was_written_on() {
    let ws = Workspace::new("missing");
    let config = ws.config("files:\n  - from: ./mtod\n    to: /etc/motd\n");
    let invalid = expect_invalid_inputs(&config);
    assert_eq!(invalid.field, "files.from");
    assert_eq!(invalid.location.line, 2);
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
    let config = ws.config("files:\n  - from: ./nope\n    to: /etc/motd\n");
    let invalid = expect_invalid_inputs(&config);
    assert!(!invalid.found.contains("/./"), "{}", invalid.found);
}

#[test]
fn a_directory_is_not_a_file_unless_the_copy_says_so() {
    let ws = Workspace::new("dir");
    fs::create_dir(ws.path().join("stuff")).expect("create dir");
    let config = ws.config("files:\n  - from: ./stuff\n    to: /etc/stuff\n");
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
    ws.passes(
        "files:\n  - from: ./stuff\n    to: /etc/stuff\n    \
         recursive: true\n    dot_files: false\n",
    );
}

#[test]
fn a_recursive_copy_of_something_that_is_not_a_directory_is_refused() {
    let ws = Workspace::new("not-a-tree");
    fs::write(ws.path().join("one"), "x").expect("write");
    let invalid = expect_invalid_inputs(&ws.config(
        "files:\n  - from: ./one\n    to: /etc/one\n    \
         recursive: true\n    dot_files: true\n",
    ));
    assert_eq!(
        invalid.problem,
        "a recursive copy of something that is not a directory"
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
        "files:\n  - from: ./etc\n    to: /etc\n    \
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

    ws.passes(
        "files:\n  - from: ./srv\n    to: /srv\n    \
         recursive: true\n    dot_files: false\n",
    );
}

#[test]
fn a_tree_that_would_land_a_file_of_keys_in_a_home_is_refused() {
    // Decision 0229: a tree copied into ~/.ssh with an authorized_keys in it
    // grants nothing, as the file copied alone would not; the rest of ~/.ssh
    // is the person's to be given.
    let ws = Workspace::new("tree-keys");
    fs::create_dir_all(ws.path().join("ssh")).expect("create dirs");
    fs::write(ws.path().join("ssh/config"), "Host *\n").expect("write");
    fs::write(ws.path().join("ssh/authorized_keys"), "ssh-ed25519 AAAA\n").expect("write");

    let invalid = expect_invalid_inputs(&ws.config(
        "files:\n  - from: ./ssh\n    to: /home/ada/.ssh\n    \
         recursive: true\n    dot_files: false\n",
    ));
    assert_eq!(invalid.field, "files.from");
    assert!(
        invalid
            .found
            .ends_with("would land at /home/ada/.ssh/authorized_keys"),
        "{}",
        invalid.found
    );
    assert!(invalid.remedy.contains("`ssh.users`"), "{}", invalid.remedy);

    fs::remove_file(ws.path().join("ssh/authorized_keys")).expect("removed");
    ws.passes(
        "files:\n  - from: ./ssh\n    to: /home/ada/.ssh\n    \
         recursive: true\n    dot_files: false\n",
    );
}

#[test]
fn a_dot_file_the_copy_excludes_is_not_looked_at() {
    // The answer decides what the copy covers, so it has to decide what the
    // check covers too -- otherwise a tree is refused for a file that was
    // never going to be copied.
    let ws = Workspace::new("tree-dot");
    let closed = ws.path().join("stuff/.closed");
    fs::create_dir_all(&closed).expect("create dirs");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).expect("chmod");

    let body = "files:\n  - from: ./stuff\n    to: /etc/stuff\n    \
                recursive: true\n    dot_files: ";
    let without = check(&ws.config(&format!("{body}false\n")));
    let with = check(&ws.config(&format!("{body}true\n")));

    // Put it back before anything can fail, or the workspace cannot be
    // removed afterwards.
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).expect("chmod back");

    without.unwrap_or_else(|error| panic!("should be accepted:\n{}", atomos_error::said(&error)));
    match with {
        Err(Error::Invalid(invalid)) => {
            assert!(invalid.found.contains(".closed"), "{}", invalid.found);
        }
        other => panic!("expected the inputs to be rejected, got {other:?}"),
    }
}

#[test]
fn an_ordinary_mode_on_an_ordinary_source_passes() {
    let ws = Workspace::new("ordinary");
    let file = ws.write("app.conf", "key = value\n");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).expect("chmod");
    let config =
        ws.config("files:\n  - from: ./app.conf\n    to: /etc/app.conf\n    mode: \"0600\"\n");
    check(&config).expect("nothing to object to");
}

#[test]
fn an_absolute_source_is_taken_as_written() {
    // Relative sources resolve against the configuration's directory; an
    // absolute one is not joined to anything.
    let ws = Workspace::new("absolute");
    let file = ws.write("shared.conf", "x");
    let config = ws.config(&format!(
        "files:\n  - from: {}\n    to: /etc/shared.conf\n    mode: \"0644\"\n",
        file.display()
    ));
    check(&config).expect("an absolute source resolves to itself");
}

#[test]
fn an_absolute_source_that_is_missing_is_reported_as_written() {
    let ws = Workspace::new("absolute-missing");
    let config = ws.config(
        "files:\n  - from: /nonexistent/atomos/shared.conf\n    to: /etc/x\n    mode: \"0644\"\n",
    );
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
    // With a mode declared, since without one it is private on disk first.
    let ws = Workspace::new("tree-unreadable");
    let closed = ws.path().join("stuff/closed");
    fs::create_dir_all(&closed).expect("create dirs");
    fs::write(closed.join("inside"), "x").expect("write");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).expect("chmod");

    let invalid = expect_invalid_inputs(&ws.config(
        "files:\n  - from: ./stuff\n    to: /etc/stuff\n    \
         recursive: true\n    dot_files: false\n    mode: \"0644\"\n",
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
        "files:\n  - from: ./stuff\n    to: /etc/stuff\n    \
         recursive: true\n    dot_files: false\n    mode: \"0644\"\n",
    ));

    // Put it back, or the workspace cannot be removed afterwards.
    fs::set_permissions(&listed, fs::Permissions::from_mode(0o755)).expect("chmod back");

    assert_eq!(invalid.problem, "something inside the tree cannot be read");
    assert!(invalid.found.contains("listed/inside"), "{}", invalid.found);
}

/// Set a path's permission bits, without following a link.
fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

#[test]
fn a_link_out_of_the_project_on_the_way_to_a_source_needs_a_declared_mode() {
    // `./outside/token` is spelled like a file of the project; through the
    // link it is the absolute path level two refuses without a mode, and is
    // judged where it leads, not by how it is written.
    let ws = Workspace::new("link-out");
    let elsewhere = Workspace::new("link-out-elsewhere");
    let token = elsewhere.write("token", "secret\n");
    chmod(&token, 0o644);
    std::os::unix::fs::symlink(elsewhere.path(), ws.path().join("outside")).expect("link");

    let invalid = expect_invalid_inputs(
        &ws.config("files:\n  - from: ./outside/token\n    to: /etc/app/token\n"),
    );
    assert_eq!(invalid.field, "files.mode");
    assert_eq!(
        invalid.problem,
        "a source outside the project without a declared mode"
    );
    let resolved = fs::canonicalize(&token).expect("canonical");
    assert!(
        invalid.found.contains(&resolved.display().to_string()),
        "the message names where the link leads: {}",
        invalid.found
    );
    assert!(
        invalid.remedy.contains("Write the mode you mean"),
        "{}",
        invalid.remedy
    );

    ws.passes("files:\n  - from: ./outside/token\n    to: /etc/app/token\n    mode: \"0600\"\n");
}

#[test]
fn a_tree_named_through_a_link_out_of_the_project_needs_a_declared_mode() {
    // A tree is walked where its root leads, so that is where it is judged.
    let ws = Workspace::new("tree-link-out");
    let elsewhere = Workspace::new("tree-link-out-elsewhere");
    elsewhere.write("index.html", "page");
    chmod(elsewhere.path(), 0o755);
    std::os::unix::fs::symlink(elsewhere.path(), ws.path().join("site")).expect("link");
    let body = "files:\n  - from: ./site\n    to: /srv/site\n    recursive: true\n    \
                dot_files: false\n";

    let invalid = expect_invalid_inputs(&ws.config(body));
    assert_eq!(
        invalid.problem,
        "a source outside the project without a declared mode"
    );

    ws.passes(&format!("{body}    mode: \"0644\"\n"));
}

#[test]
fn a_link_that_stays_in_the_project_or_is_copied_as_a_link_passes() {
    // A link on the way that leads to another directory of the project keeps
    // the source in it. A link named as the source is copied as a link --
    // whatever it points at, no bytes of it reach the image -- so where it
    // points is no mode's business.
    let ws = Workspace::new("link-in");
    let elsewhere = Workspace::new("link-in-elsewhere");
    let token = elsewhere.write("token", "secret\n");
    fs::create_dir(ws.path().join("real")).expect("mkdir");
    ws.write("real/motd", "hello\n");
    std::os::unix::fs::symlink("real", ws.path().join("alias")).expect("link");
    std::os::unix::fs::symlink(&token, ws.path().join("pointer")).expect("link");

    ws.passes("files:\n  - from: ./alias/motd\n    to: /etc/motd\n");
    ws.passes("files:\n  - from: pointer\n    to: /etc/pointer\n");
}

#[test]
fn a_file_private_on_disk_needs_a_declared_mode() {
    // 0600 is somebody's decision, and Git's 0644 would undo it in the image
    // without a word; so is 0640, which nothing on disk tells apart from a
    // checkout under umask 027.
    for on_disk in [0o600, 0o640, 0o604] {
        let ws = Workspace::new("private-file");
        let token = ws.write("token", "secret\n");
        chmod(&token, on_disk);

        let invalid =
            expect_invalid_inputs(&ws.config("files:\n  - from: ./token\n    to: /etc/token\n"));
        assert_eq!(invalid.field, "files.mode", "{on_disk:04o}");
        assert_eq!(
            invalid.problem,
            "a source private on disk without a declared mode"
        );
        assert!(
            invalid
                .found
                .ends_with(&format!("token is a file at {on_disk:04o} on disk")),
            "{}",
            invalid.found
        );
        assert!(
            invalid
                .remedy
                .starts_with("this file is private on disk; declare the mode you mean"),
            "{}",
            invalid.remedy
        );

        ws.passes("files:\n  - from: ./token\n    to: /etc/token\n    mode: \"0600\"\n");
    }
}

#[test]
fn a_checkout_under_umask_002_or_022_is_never_private() {
    // 0664 and 0644, 0775 and 0755: what Git checks out under the two common
    // umasks, the executable bit either way. Each becomes Git's mode in the
    // image (`atomos-modules`' tests/files.rs); none is refused here.
    let ws = Workspace::new("ordinary-umask");
    for (name, on_disk) in [
        ("motd-002", 0o664),
        ("motd-022", 0o644),
        ("hook-002", 0o775),
        ("hook-022", 0o755),
    ] {
        chmod(&ws.write(name, "x\n"), on_disk);
        ws.passes(&format!("files:\n  - from: {name}\n    to: /etc/{name}\n"));
    }
    for (directory, on_disk) in [("site-002", 0o775), ("site-022", 0o755)] {
        fs::create_dir(ws.path().join(directory)).expect("mkdir");
        chmod(&ws.write(&format!("{directory}/index.html"), "page"), 0o664);
        chmod(&ws.path().join(directory), on_disk);
        ws.passes(&format!(
            "files:\n  - from: ./{directory}\n    to: /srv/{directory}\n    \
             recursive: true\n    dot_files: false\n"
        ));
    }
}

#[test]
fn a_directory_private_on_disk_in_a_tree_needs_a_declared_mode() {
    // A 0700 directory keeps its names and everything in it from everybody
    // else; the 0755 a copy gives it without a mode would hand them out.
    let ws = Workspace::new("private-directory");
    let keys = ws.path().join("site/keys");
    fs::create_dir_all(&keys).expect("mkdir");
    chmod(&ws.write("site/keys/host", "material"), 0o644);
    chmod(&keys, 0o700);
    let body = "files:\n  - from: ./site\n    to: /srv/site\n    recursive: true\n    \
                dot_files: false\n";

    let invalid = expect_invalid_inputs(&ws.config(body));
    assert_eq!(invalid.field, "files.mode");
    assert_eq!(
        invalid.problem,
        "a source private on disk without a declared mode"
    );
    assert!(
        invalid
            .found
            .ends_with("site/keys is a directory at 0700 on disk"),
        "{}",
        invalid.found
    );
    assert!(
        invalid
            .remedy
            .starts_with("this directory is private on disk; declare the mode you mean"),
        "{}",
        invalid.remedy
    );

    ws.passes(&format!("{body}    mode: \"0640\"\n"));
}

#[test]
fn a_tree_whose_root_is_private_on_disk_needs_a_declared_mode() {
    let ws = Workspace::new("private-root");
    let site = ws.path().join("site");
    fs::create_dir(&site).expect("mkdir");
    chmod(&ws.write("site/index.html", "page"), 0o644);
    chmod(&site, 0o750);

    let invalid = expect_invalid_inputs(&ws.config(
        "files:\n  - from: ./site\n    to: /srv/site\n    recursive: true\n    \
         dot_files: false\n",
    ));
    assert!(
        invalid
            .found
            .ends_with("site is a directory at 0750 on disk"),
        "{}",
        invalid.found
    );
}

#[test]
fn a_private_file_in_a_tree_needs_a_declared_mode_unless_the_copy_leaves_it_out() {
    // The dot-file answer decides what the copy covers, so it decides what
    // is judged: a private `.env` the copy leaves behind is nobody's concern.
    let ws = Workspace::new("private-in-tree");
    fs::create_dir(ws.path().join("site")).expect("mkdir");
    chmod(&ws.write("site/index.html", "page"), 0o644);
    chmod(&ws.write("site/.env", "TOKEN=x"), 0o600);
    let body = "files:\n  - from: ./site\n    to: /srv/site\n    recursive: true\n    dot_files: ";

    ws.passes(&format!("{body}false\n"));
    let invalid = expect_invalid_inputs(&ws.config(&format!("{body}true\n")));
    assert!(
        invalid
            .found
            .ends_with("site/.env is a file at 0600 on disk"),
        "{}",
        invalid.found
    );
}

// --- a test's files (roadmap M3.151) ----------------------------------------
//
// Equivalence partitions of a test's file's source, held to the rules a
// copy's source is held to: there, one file, and its mode declared where
// Git's would widen what it withholds -- relative to the file that names the
// test, the machine's or the project's.

/// The test that imports a file from `from`, with `mode` where it is
/// written.
fn importing(from: &str, mode: &str) -> String {
    format!(
        "tests:\n  - name: imported\n    command: [/bin/true]\n    files:\n      - from: \
         {from}\n        to: /srv/import/readings.csv\n{mode}"
    )
}

#[test]
fn a_test_s_file_that_is_there_passes_and_one_that_is_not_fails_at_its_line() {
    let ws = Workspace::new("test-file");
    ws.write("readings.csv", "4,2\n");
    ws.passes(&importing("./readings.csv", ""));
    let invalid = expect_invalid_inputs(&ws.config(&importing("./readngs.csv", "")));
    assert_eq!(invalid.field, "tests.files.from");
    assert_eq!(invalid.location.line, 5);
    assert_eq!(invalid.problem, "the source is not there");
}

#[test]
fn a_test_s_file_is_one_file_and_says_its_mode_where_it_is_private() {
    let ws = Workspace::new("test-file-kinds");
    fs::create_dir(ws.path().join("readings")).expect("a directory");
    ws.write("table.csv", "4,2\n");
    std::os::unix::fs::symlink("table.csv", ws.path().join("linked.csv")).expect("a link");
    // A directory, and a link to a regular file: the file named is laid as
    // it is, and neither is one.
    for named in ["readings", "linked.csv"] {
        let invalid = expect_invalid_inputs(&ws.config(&importing(named, "")));
        assert_eq!(invalid.field, "tests.files.from", "{named}");
        assert_eq!(
            invalid.problem, "a test's file whose source is no regular file",
            "{named}"
        );
    }
    ws.passes(&importing("table.csv", ""));
    let private = ws.write("token", "secret-free\n");
    fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).expect("private");
    let invalid = expect_invalid_inputs(&ws.config(&importing("token", "")));
    assert_eq!(invalid.field, "tests.files.mode");
    assert!(invalid.problem.contains("private on disk"), "{invalid:?}");
    ws.passes(&importing("token", "        mode: \"0600\"\n"));
}

#[test]
fn a_project_s_test_reads_its_files_beside_the_project_file() {
    let ws = Workspace::new("test-file-project");
    fs::create_dir(ws.path().join("machines")).expect("a directory");
    fs::create_dir(ws.path().join("tests")).expect("a directory");
    ws.write("tests/readings.csv", "4,2\n");
    let project = ws.write(
        "atomos.project.yaml",
        "tests:\n  - name: imported\n    on: gw\n    command: [/bin/true]\n    files:\n      - \
         from: tests/readings.csv\n        to: /srv/import/readings.csv\n",
    );
    let machine = ws.write("machines/gw.atomos.yaml", "");
    let config = atomos_config::recommended::on(&fs::read_to_string(&project).expect("read"), "")
        .expect("assembled");
    inputs::check(&config, &machine, Some(&project)).expect("beside the project file");
    // Read beside the machine's file, where the project does not name
    // itself, it is not there.
    let refused = inputs::check(&config, &machine, None).expect_err("not beside the machine");
    assert_eq!(refused.field(), "tests.files.from");
}

#[test]
fn a_test_s_file_s_source_is_resolved_beside_the_file_that_names_its_test() {
    // Roadmap M3.151, Q-146 -- requirement: `atomos test` reads each test's
    // file from the configuration it has just read, relative to the file
    // that names the test, as the input check looks at it. Technique:
    // equivalence partitions of who names the test -- the project, the
    // machine, a machine's file named without a directory. Oracle: the
    // directories `check` passes the same sources in.
    let ws = Workspace::new("test-file-sources");
    fs::create_dir(ws.path().join("machines")).expect("a directory");
    let project = ws.write(
        "atomos.project.yaml",
        "tests:\n  - name: shared\n    on: gw\n    command: [/bin/true]\n    files:\n      - \
         from: tests/shared.csv\n        to: /srv/shared.csv\n",
    );
    let machine_s = "tests:\n  - name: imported\n    command: [/bin/true]\n    files:\n      - \
                     from: ./readings.csv\n        to: /srv/import/readings.csv\n      - from: \
                     /srv/exports/expected.csv\n        to: /srv/import/expected.csv\n        \
                     mode: \"0600\"\n";
    let machine = ws.write("machines/gw.atomos.yaml", machine_s);
    let config =
        atomos_config::recommended::on(&fs::read_to_string(&project).expect("read"), machine_s)
            .expect("assembled");
    let source = |claim: &str, to: &str, directory: &Path, from: &str| inputs::TestSource {
        claim: claim.to_owned(),
        to: to.to_owned(),
        directory: directory.to_owned(),
        from: from.to_owned(),
    };
    let beside_the_machine = ws.path().join("machines");
    assert_eq!(
        inputs::test_sources(&config, &machine, Some(&project)),
        [
            source(
                "tests:imported",
                "/srv/import/readings.csv",
                &beside_the_machine,
                "./readings.csv"
            ),
            source(
                "tests:imported",
                "/srv/import/expected.csv",
                &beside_the_machine,
                "/srv/exports/expected.csv"
            ),
            source(
                "tests:shared",
                "/srv/shared.csv",
                ws.path(),
                "tests/shared.csv"
            ),
        ]
    );
    // A machine's own file named without a directory, and no project: `.`.
    let alone = inputs::test_sources(&config, Path::new("gw.atomos.yaml"), None);
    assert_eq!(
        alone
            .iter()
            .map(|source| source.directory.as_path())
            .collect::<Vec<_>>(),
        [Path::new("."); 3]
    );
}

/// A machine with a desktop for `ada` whose one font is `file`, under
/// OFL-1.1 with the embedding right `embedding`.
fn with_a_font(file: &str, embedding: &str) -> String {
    format!(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: \
         [ada]\n  fonts:\n    - file: {file}\n      licence: OFL-1.1\n      embedding: \
         {embedding}\n"
    )
}

/// Verifies: REQ-IMAGE-358. Technique: partition. Oracle: reference (the
/// font's own `OS/2` table states installable embedding).
#[test]
fn a_font_that_reads_with_the_right_its_entry_names_passes() {
    let space = Workspace::new("font-reads");
    fs::create_dir(space.path().join("fonts")).expect("a directory");
    fs::write(
        space.path().join("fonts/LiberationSans-Regular.ttf"),
        atomos_font::Face::SansRegular.program(),
    )
    .expect("the font written");
    space.passes(&with_a_font(
        "fonts/LiberationSans-Regular.ttf",
        "installable",
    ));
    // A kiosk's font is read the same way.
    space.passes(
        "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: \
         https://example.com/\n  fonts:\n    - file: fonts/LiberationSans-Regular.ttf\n      \
         licence: OFL-1.1\n      embedding: installable\n",
    );
}

/// Verifies: REQ-IMAGE-358. Technique: partition. Oracle: reference.
#[test]
fn a_font_whose_faces_state_another_right_is_refused_saying_both() {
    let space = Workspace::new("font-right");
    fs::write(
        space.path().join("Sans.ttf"),
        atomos_font::Face::SansRegular.program(),
    )
    .expect("the font written");
    let invalid = expect_invalid_inputs(&space.config(&with_a_font("Sans.ttf", "restricted")));
    assert_eq!(invalid.field, "desktop.fonts.file");
    assert_eq!(invalid.location.line, 8);
    assert!(
        invalid.found.contains(
            "its face Liberation Sans Regular states the embedding right installable in its OS/2 \
             table, and the entry names restricted"
        ),
        "{}",
        invalid.found
    );
    assert!(
        invalid
            .problem
            .contains("cannot carry as its entry names it"),
        "{}",
        invalid.problem
    );
}

/// Verifies: REQ-IMAGE-358. Technique: partition. Oracle: specification.
#[test]
fn a_font_that_is_not_there_or_no_font_or_no_file_is_refused() {
    let space = Workspace::new("font-unread");
    space.write("notes.ttf", "a text, which is no font");
    fs::create_dir(space.path().join("folder.ttf")).expect("a directory");
    std::os::unix::fs::symlink("notes.ttf", space.path().join("linked.ttf")).expect("a link");
    let _socket =
        std::os::unix::net::UnixListener::bind(space.path().join("socket.ttf")).expect("a socket");
    for (file, problem, found) in [
        (
            "missing.ttf",
            "the font file is not there",
            "missing.ttf: No such file or directory",
        ),
        (
            "notes.ttf",
            "a font file the image cannot carry",
            "the file is no TrueType or OpenType font or collection the font reader reads",
        ),
        (
            "folder.ttf",
            "a font that is not a file itself",
            "folder.ttf is a directory",
        ),
        (
            "linked.ttf",
            "a font that is not a file itself",
            "linked.ttf is a link",
        ),
        (
            "socket.ttf",
            "a font that is not a file itself",
            "socket.ttf is no regular file",
        ),
    ] {
        let invalid = expect_invalid_inputs(&space.config(&with_a_font(file, "installable")));
        assert_eq!(invalid.field, "desktop.fonts.file", "{file}");
        assert!(
            invalid.problem.contains(problem),
            "{file}: {}",
            invalid.problem
        );
        assert!(invalid.found.contains(found), "{file}: {}", invalid.found);
    }
}

/// Verifies: REQ-IMAGE-358. Technique: partition. Oracle: specification.
#[test]
fn a_font_outside_the_project_is_refused_however_its_path_is_written() {
    let space = Workspace::new("font-outside");
    let elsewhere = Workspace::new("font-elsewhere");
    fs::write(
        elsewhere.path().join("Sans.ttf"),
        atomos_font::Face::SansRegular.program(),
    )
    .expect("the font written");
    std::os::unix::fs::symlink(elsewhere.path(), space.path().join("fonts")).expect("a link");
    let absolute = elsewhere.path().join("Sans.ttf");
    for file in [
        "fonts/Sans.ttf",
        absolute.to_str().expect("a path in UTF-8"),
    ] {
        let invalid = expect_invalid_inputs(&space.config(&with_a_font(file, "installable")));
        assert_eq!(invalid.field, "desktop.fonts.file", "{file}");
        assert_eq!(invalid.problem, "a font outside the project", "{file}");
        assert!(
            invalid.found.contains(", outside "),
            "{file}: {}",
            invalid.found
        );
    }
}
