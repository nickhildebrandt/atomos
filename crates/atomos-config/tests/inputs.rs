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

/// `contents` written as the file `name` in the test's directory `at`.
fn write(at: &Path, name: &str, contents: &str) -> PathBuf {
    let path = at.join(name);
    fs::write(&path, contents).expect("write fixture");
    path
}

/// `body` written as the configuration in the test's directory `at`.
fn config(at: &Path, body: &str) -> PathBuf {
    write(at, "gw.atomos.yaml", body)
}

/// Write a configuration in `at` and require the input check to pass it.
fn passes(at: &Path, body: &str) {
    let path = config(at, body);
    check(&path)
        .unwrap_or_else(|error| panic!("should be accepted:\n{}", atomos_error::said(&error)));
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
    let ws = atomos_testkit::directory!();
    write(ws.path(), "motd", "hello\n");
    let config = config(ws.path(), "files:\n  - from: ./motd\n    to: /etc/motd\n");
    check(&config).expect("the source exists");
}

#[test]
fn a_missing_source_fails_at_the_line_it_was_written_on() {
    let ws = atomos_testkit::directory!();
    let config = config(ws.path(), "files:\n  - from: ./mtod\n    to: /etc/motd\n");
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
    let ws = atomos_testkit::directory!();
    let config = config(ws.path(), "files:\n  - from: ./nope\n    to: /etc/motd\n");
    let invalid = expect_invalid_inputs(&config);
    assert!(!invalid.found.contains("/./"), "{}", invalid.found);
}

#[test]
fn a_directory_is_not_a_file_unless_the_copy_says_so() {
    let ws = atomos_testkit::directory!();
    fs::create_dir(ws.path().join("stuff")).expect("create dir");
    let config = config(ws.path(), "files:\n  - from: ./stuff\n    to: /etc/stuff\n");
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
    let ws = atomos_testkit::directory!();
    fs::create_dir_all(ws.path().join("stuff/deeper")).expect("create dirs");
    fs::write(ws.path().join("stuff/a"), "one").expect("write");
    fs::write(ws.path().join("stuff/deeper/b"), "two").expect("write");
    passes(
        ws.path(),
        "files:\n  - from: ./stuff\n    to: /etc/stuff\n    \
         recursive: true\n    dot_files: false\n",
    );
}

#[test]
fn a_recursive_copy_of_something_that_is_not_a_directory_is_refused() {
    let ws = atomos_testkit::directory!();
    fs::write(ws.path().join("one"), "x").expect("write");
    let invalid = expect_invalid_inputs(&config(
        ws.path(),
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
    let ws = atomos_testkit::directory!();
    fs::create_dir_all(ws.path().join("etc/ssh/sshd_config.d")).expect("create dirs");
    fs::create_dir_all(ws.path().join("srv/sshd_config.d")).expect("create dirs");
    fs::write(ws.path().join("etc/ssh/sshd_config.d/00-mine.conf"), "x").expect("write");
    fs::write(ws.path().join("srv/sshd_config.d/00-mine.conf"), "x").expect("write");

    let invalid = expect_invalid_inputs(&config(
        ws.path(),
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

    passes(
        ws.path(),
        "files:\n  - from: ./srv\n    to: /srv\n    \
         recursive: true\n    dot_files: false\n",
    );
}

/// Requirement: archreview-r16 R16-5 (review finding 3, "and above") -- a
/// file deep in a tree landing above systemd's directories is refused as
/// one copied alone there, and a directory there is no harm: the tree's
/// own files below it are held to the rules where they land. Technique:
/// equivalence partitioning -- a file above, a directory above with a file
/// beside systemd's directories. Oracle: the copy of one file to the same
/// place (`files.to`), refused.
#[test]
fn a_tree_that_would_land_a_file_above_systemd_s_directories_is_refused() {
    let ws = atomos_testkit::directory!();
    fs::create_dir_all(ws.path().join("over/lib")).expect("create dirs");
    fs::write(ws.path().join("over/lib/systemd"), "x").expect("write");
    let invalid = expect_invalid_inputs(&config(
        ws.path(),
        "files:\n  - from: ./over\n    to: /usr/local\n    \
         recursive: true\n    dot_files: false\n",
    ));
    assert_eq!(invalid.field, "files.from");
    assert!(
        invalid
            .found
            .ends_with("would land at /usr/local/lib/systemd"),
        "{}",
        invalid.found
    );

    fs::create_dir_all(ws.path().join("beside/systemd/network")).expect("create dirs");
    fs::write(ws.path().join("beside/systemd/network/10-lan.network"), "x").expect("write");
    passes(
        ws.path(),
        "files:\n  - from: ./beside\n    to: /etc\n    \
         recursive: true\n    dot_files: false\n",
    );
}

#[test]
fn a_tree_that_would_land_a_file_of_keys_in_a_home_is_refused() {
    // Decision 0229: a tree copied into ~/.ssh with an authorized_keys in it
    // grants nothing, as the file copied alone would not; the rest of ~/.ssh
    // is the person's to be given.
    let ws = atomos_testkit::directory!();
    fs::create_dir_all(ws.path().join("ssh")).expect("create dirs");
    fs::write(ws.path().join("ssh/config"), "Host *\n").expect("write");
    fs::write(ws.path().join("ssh/authorized_keys"), "ssh-ed25519 AAAA\n").expect("write");

    let invalid = expect_invalid_inputs(&config(
        ws.path(),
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
    passes(
        ws.path(),
        "files:\n  - from: ./ssh\n    to: /home/ada/.ssh\n    \
         recursive: true\n    dot_files: false\n",
    );
}

#[test]
fn a_dot_file_the_copy_excludes_is_not_looked_at() {
    // The answer decides what the copy covers, so it has to decide what the
    // check covers too -- otherwise a tree is refused for a file that was
    // never going to be copied.
    let ws = atomos_testkit::directory!();
    let closed = ws.path().join("stuff/.closed");
    fs::create_dir_all(&closed).expect("create dirs");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).expect("chmod");

    let body = "files:\n  - from: ./stuff\n    to: /etc/stuff\n    \
                recursive: true\n    dot_files: ";
    let without = check(&config(ws.path(), &format!("{body}false\n")));
    let with = check(&config(ws.path(), &format!("{body}true\n")));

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
    let ws = atomos_testkit::directory!();
    let file = write(ws.path(), "app.conf", "key = value\n");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).expect("chmod");
    let config = config(
        ws.path(),
        "files:\n  - from: ./app.conf\n    to: /etc/app.conf\n    mode: \"0600\"\n",
    );
    check(&config).expect("nothing to object to");
}

#[test]
fn an_absolute_source_is_taken_as_written() {
    // Relative sources resolve against the configuration's directory; an
    // absolute one is not joined to anything.
    let ws = atomos_testkit::directory!();
    let file = write(ws.path(), "shared.conf", "x");
    let config = config(
        ws.path(),
        &format!(
            "files:\n  - from: {}\n    to: /etc/shared.conf\n    mode: \"0644\"\n",
            file.display()
        ),
    );
    check(&config).expect("an absolute source resolves to itself");
}

#[test]
fn an_absolute_source_that_is_missing_is_reported_as_written() {
    let ws = atomos_testkit::directory!();
    let config = config(
        ws.path(),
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
    let ws = atomos_testkit::directory!();
    let closed = ws.path().join("stuff/closed");
    fs::create_dir_all(&closed).expect("create dirs");
    fs::write(closed.join("inside"), "x").expect("write");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).expect("chmod");

    let invalid = expect_invalid_inputs(&config(
        ws.path(),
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
    let ws = atomos_testkit::directory!();
    let listed = ws.path().join("stuff/listed");
    fs::create_dir_all(&listed).expect("create dirs");
    fs::write(listed.join("inside"), "x").expect("write");
    fs::set_permissions(&listed, fs::Permissions::from_mode(0o444)).expect("chmod");

    let invalid = expect_invalid_inputs(&config(
        ws.path(),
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
    let ws = atomos_testkit::directory!();
    let elsewhere = atomos_testkit::directory!();
    let token = write(elsewhere.path(), "token", "secret\n");
    chmod(&token, 0o644);
    std::os::unix::fs::symlink(elsewhere.path(), ws.path().join("outside")).expect("link");

    let invalid = expect_invalid_inputs(&config(
        ws.path(),
        "files:\n  - from: ./outside/token\n    to: /etc/app/token\n",
    ));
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

    passes(
        ws.path(),
        "files:\n  - from: ./outside/token\n    to: /etc/app/token\n    mode: \"0600\"\n",
    );
}

#[test]
fn a_tree_named_through_a_link_out_of_the_project_needs_a_declared_mode() {
    // A tree is walked where its root leads, so that is where it is judged.
    let ws = atomos_testkit::directory!();
    let elsewhere = atomos_testkit::directory!();
    write(elsewhere.path(), "index.html", "page");
    chmod(elsewhere.path(), 0o755);
    std::os::unix::fs::symlink(elsewhere.path(), ws.path().join("site")).expect("link");
    let body = "files:\n  - from: ./site\n    to: /srv/site\n    recursive: true\n    \
                dot_files: false\n";

    let invalid = expect_invalid_inputs(&config(ws.path(), body));
    assert_eq!(
        invalid.problem,
        "a source outside the project without a declared mode"
    );

    passes(ws.path(), &format!("{body}    mode: \"0644\"\n"));
}

#[test]
fn a_link_that_stays_in_the_project_or_is_copied_as_a_link_passes() {
    // A link on the way that leads to another directory of the project keeps
    // the source in it. A link named as the source is copied as a link --
    // whatever it points at, no bytes of it reach the image -- so where it
    // points is no mode's business.
    let ws = atomos_testkit::directory!();
    let elsewhere = atomos_testkit::directory!();
    let token = write(elsewhere.path(), "token", "secret\n");
    fs::create_dir(ws.path().join("real")).expect("mkdir");
    write(ws.path(), "real/motd", "hello\n");
    std::os::unix::fs::symlink("real", ws.path().join("alias")).expect("link");
    std::os::unix::fs::symlink(&token, ws.path().join("pointer")).expect("link");

    passes(
        ws.path(),
        "files:\n  - from: ./alias/motd\n    to: /etc/motd\n",
    );
    passes(
        ws.path(),
        "files:\n  - from: pointer\n    to: /etc/pointer\n",
    );
}

#[test]
fn a_file_private_on_disk_needs_a_declared_mode() {
    // 0600 is somebody's decision, and Git's 0644 would undo it in the image
    // without a word; so is 0640, which nothing on disk tells apart from a
    // checkout under umask 027.
    for on_disk in [0o600, 0o640, 0o604] {
        let ws = atomos_testkit::directory!();
        let token = write(ws.path(), "token", "secret\n");
        chmod(&token, on_disk);

        let invalid = expect_invalid_inputs(&config(
            ws.path(),
            "files:\n  - from: ./token\n    to: /etc/token\n",
        ));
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

        passes(
            ws.path(),
            "files:\n  - from: ./token\n    to: /etc/token\n    mode: \"0600\"\n",
        );
    }
}

#[test]
fn a_checkout_under_umask_002_or_022_is_never_private() {
    // 0664 and 0644, 0775 and 0755: what Git checks out under the two common
    // umasks, the executable bit either way. Each becomes Git's mode in the
    // image (`atomos-modules`' tests/files.rs); none is refused here.
    let ws = atomos_testkit::directory!();
    for (name, on_disk) in [
        ("motd-002", 0o664),
        ("motd-022", 0o644),
        ("hook-002", 0o775),
        ("hook-022", 0o755),
    ] {
        chmod(&write(ws.path(), name, "x\n"), on_disk);
        passes(
            ws.path(),
            &format!("files:\n  - from: {name}\n    to: /etc/{name}\n"),
        );
    }
    for (directory, on_disk) in [("site-002", 0o775), ("site-022", 0o755)] {
        fs::create_dir(ws.path().join(directory)).expect("mkdir");
        chmod(
            &write(ws.path(), &format!("{directory}/index.html"), "page"),
            0o664,
        );
        chmod(&ws.path().join(directory), on_disk);
        passes(
            ws.path(),
            &format!(
                "files:\n  - from: ./{directory}\n    to: /srv/{directory}\n    \
             recursive: true\n    dot_files: false\n"
            ),
        );
    }
}

#[test]
fn a_directory_private_on_disk_in_a_tree_needs_a_declared_mode() {
    // A 0700 directory keeps its names and everything in it from everybody
    // else; the 0755 a copy gives it without a mode would hand them out.
    let ws = atomos_testkit::directory!();
    let keys = ws.path().join("site/keys");
    fs::create_dir_all(&keys).expect("mkdir");
    chmod(&write(ws.path(), "site/keys/host", "material"), 0o644);
    chmod(&keys, 0o700);
    let body = "files:\n  - from: ./site\n    to: /srv/site\n    recursive: true\n    \
                dot_files: false\n";

    let invalid = expect_invalid_inputs(&config(ws.path(), body));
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

    passes(ws.path(), &format!("{body}    mode: \"0640\"\n"));
}

#[test]
fn a_tree_whose_root_is_private_on_disk_needs_a_declared_mode() {
    let ws = atomos_testkit::directory!();
    let site = ws.path().join("site");
    fs::create_dir(&site).expect("mkdir");
    chmod(&write(ws.path(), "site/index.html", "page"), 0o644);
    chmod(&site, 0o750);

    let invalid = expect_invalid_inputs(&config(
        ws.path(),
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
    let ws = atomos_testkit::directory!();
    fs::create_dir(ws.path().join("site")).expect("mkdir");
    chmod(&write(ws.path(), "site/index.html", "page"), 0o644);
    chmod(&write(ws.path(), "site/.env", "TOKEN=x"), 0o600);
    let body = "files:\n  - from: ./site\n    to: /srv/site\n    recursive: true\n    dot_files: ";

    passes(ws.path(), &format!("{body}false\n"));
    let invalid = expect_invalid_inputs(&config(ws.path(), &format!("{body}true\n")));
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
    let ws = atomos_testkit::directory!();
    write(ws.path(), "readings.csv", "4,2\n");
    passes(ws.path(), &importing("./readings.csv", ""));
    let invalid = expect_invalid_inputs(&config(ws.path(), &importing("./readngs.csv", "")));
    assert_eq!(invalid.field, "tests.files.from");
    assert_eq!(invalid.location.line, 5);
    assert_eq!(invalid.problem, "the source is not there");
}

#[test]
fn a_test_s_file_is_one_file_and_says_its_mode_where_it_is_private() {
    let ws = atomos_testkit::directory!();
    fs::create_dir(ws.path().join("readings")).expect("a directory");
    write(ws.path(), "table.csv", "4,2\n");
    std::os::unix::fs::symlink("table.csv", ws.path().join("linked.csv")).expect("a link");
    // A directory, and a link to a regular file: the file named is laid as
    // it is, and neither is one.
    for named in ["readings", "linked.csv"] {
        let invalid = expect_invalid_inputs(&config(ws.path(), &importing(named, "")));
        assert_eq!(invalid.field, "tests.files.from", "{named}");
        assert_eq!(
            invalid.problem, "a test's file whose source is no regular file",
            "{named}"
        );
    }
    passes(ws.path(), &importing("table.csv", ""));
    let private = write(ws.path(), "token", "secret-free\n");
    fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).expect("private");
    let invalid = expect_invalid_inputs(&config(ws.path(), &importing("token", "")));
    assert_eq!(invalid.field, "tests.files.mode");
    assert!(invalid.problem.contains("private on disk"), "{invalid:?}");
    passes(ws.path(), &importing("token", "        mode: \"0600\"\n"));
}

#[test]
fn a_project_s_test_reads_its_files_beside_the_project_file() {
    let ws = atomos_testkit::directory!();
    fs::create_dir(ws.path().join("machines")).expect("a directory");
    fs::create_dir(ws.path().join("tests")).expect("a directory");
    write(ws.path(), "tests/readings.csv", "4,2\n");
    let project = write(
        ws.path(),
        "atomos.project.yaml",
        "tests:\n  - name: imported\n    on: gw\n    command: [/bin/true]\n    files:\n      - \
         from: tests/readings.csv\n        to: /srv/import/readings.csv\n",
    );
    let machine = write(ws.path(), "machines/gw.atomos.yaml", "");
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
    let ws = atomos_testkit::directory!();
    fs::create_dir(ws.path().join("machines")).expect("a directory");
    let project = write(
        ws.path(),
        "atomos.project.yaml",
        "tests:\n  - name: shared\n    on: gw\n    command: [/bin/true]\n    files:\n      - \
         from: tests/shared.csv\n        to: /srv/shared.csv\n",
    );
    let machine_s = "tests:\n  - name: imported\n    command: [/bin/true]\n    files:\n      - \
                     from: ./readings.csv\n        to: /srv/import/readings.csv\n      - from: \
                     /srv/exports/expected.csv\n        to: /srv/import/expected.csv\n        \
                     mode: \"0600\"\n";
    let machine = write(ws.path(), "machines/gw.atomos.yaml", machine_s);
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

/// A supplier's program, its SHA-256 as `sha256sum` writes it of the bytes
/// [`program`] writes.
const PROGRAM: &str = "the supplier's program\n";

/// The supplier's program, at `vendor/program` in the test's directory
/// `at`, and its SHA-256.
fn program(at: &Path) -> String {
    fs::create_dir_all(at.join("vendor")).expect("a directory");
    write(at, "vendor/program", PROGRAM);
    sha256(PROGRAM.as_bytes())
}

/// The SHA-256 of `bytes`, by the one digest atomos computes.
fn sha256(bytes: &[u8]) -> String {
    atomos_security_documents::evidence::Digest::of(bytes).to_string()
}

/// A supplier's CycloneDX bill of a program, naming `sha256` as its
/// subject's, where it names one.
fn supplier_bill(sha256: Option<&str>) -> String {
    let hashes = sha256.map_or_else(String::new, |digest| {
        format!(r#", "hashes": [{{"alg": "SHA-256", "content": "{digest}"}}]"#)
    });
    format!(
        r#"{{"bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {{"component": {{"type": "application", "bom-ref": "program",
              "name": "program", "version": "3.1"{hashes}}}}},
            "components": [{{"type": "library", "bom-ref": "a", "name": "a", "version": "1.0",
              "purl": "pkg:cargo/a@1.0"}}]}}"#
    )
}

/// A supplier's OpenVEX statement on `CVE-2025-1` about `product`.
fn supplier_statements(product: &str) -> String {
    format!(
        r#"{{"@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://supplier.example/vex/1", "author": "Supplier",
            "timestamp": "2026-12-01T09:00:00Z", "version": 1,
            "statements": [{{"vulnerability": {{"name": "CVE-2025-1"}},
              "products": [{product}], "status": "affected",
              "action_statement": "update to 3.2"}}]}}"#
    )
}

/// A configuration copying the supplier's program with `documents`.
fn attached(documents: &[&str]) -> String {
    let listed: String = documents
        .iter()
        .flat_map(|document| ["\n      - ", document])
        .collect();
    format!(
        "files:\n  - from: ./vendor/program\n    to: /usr/local/bin/program\n    \
         security_documents:{listed}\n"
    )
}

#[test]
fn a_supplier_s_documents_bound_unbound_and_of_its_components_are_taken() {
    // Requirement: a copy's documents are read by their content and held to
    // its bytes: one naming the copy's SHA-256 is bound, one naming none is
    // unbound, and statements of a component its bill declares speak for
    // the copy, as do statements of a part of the copy its bills do not
    // declare (decision 0281, R3 and R4; roadmap M4.105). Technique:
    // partitions of what is accepted. Oracle: R3 and R4 as written.
    let ws = atomos_testkit::directory!();
    let digest = program(ws.path());
    write(
        ws.path(),
        "vendor/bound.cdx.json",
        &supplier_bill(Some(&digest)),
    );
    write(ws.path(), "vendor/unbound.cdx.json", &supplier_bill(None));
    write(
        ws.path(),
        "vendor/by-digest.openvex.json",
        &supplier_statements(&format!(
            r#"{{"@id": "program", "hashes": {{"sha-256": "{digest}"}}}}"#
        )),
    );
    write(
        ws.path(),
        "vendor/of-a-component.openvex.json",
        &supplier_statements(r#"{"@id": "pkg:cargo/a@1.0"}"#),
    );
    // Of a part of the copy no bill declares: about the copy all the same.
    write(
        ws.path(),
        "vendor/of-a-part.openvex.json",
        &supplier_statements(&format!(
            r#"{{"@id": "program", "hashes": {{"sha-256": "{digest}"}},
                "subcomponents": [{{"@id": "pkg:cargo/undeclared@1.0"}}]}}"#
        )),
    );
    passes(
        ws.path(),
        &attached(&[
            "./vendor/bound.cdx.json",
            "vendor/unbound.cdx.json",
            "./vendor/by-digest.openvex.json",
            "./vendor/of-a-component.openvex.json",
            "./vendor/of-a-part.openvex.json",
        ]),
    );
}

#[test]
fn a_supplier_s_document_about_other_bytes_is_refused_naming_both() {
    // Requirement: a document naming another digest than its subject's is
    // refused at its line, both named (decision 0281, R3). Technique: the
    // refused cell of R1's table, a document of the release before.
    // Oracle: R3 as written; the digests by `sha256sum`'s rule.
    let ws = atomos_testkit::directory!();
    let digest = program(ws.path());
    let before = sha256(b"the release before\n");
    write(
        ws.path(),
        "vendor/program.cdx.json",
        &supplier_bill(Some(&before)),
    );
    let config = config(ws.path(), &attached(&["./vendor/program.cdx.json"]));
    let invalid = expect_invalid_inputs(&config);
    assert_eq!(invalid.field, "files.security_documents");
    assert_eq!(invalid.location.line, 5);
    assert_eq!(
        invalid.problem,
        "a document about other bytes than the copy's"
    );
    assert!(invalid.expected.contains(&digest), "{}", invalid.expected);
    assert!(invalid.found.contains(&before), "{}", invalid.found);
}

#[test]
fn a_link_s_documents_name_no_bytes_and_a_document_is_read_through_its_link() {
    // Requirement: a link named as a copy's source is copied as a link, so
    // it holds no bytes a document could name: a document naming a SHA-256
    // is refused, one naming none taken; a document named through a link is
    // the file it leads to, as the build and the step read it (decision
    // 0281, R3; roadmap M4.105, review 1 findings 1 and 2). Technique:
    // partitions -- a bound bill and an unbound one, the second named
    // through a link. Oracle: R3; the copy's rule for links.
    let ws = atomos_testkit::directory!();
    let digest = program(ws.path());
    std::os::unix::fs::symlink("program", ws.path().join("vendor/current")).expect("a link");
    write(
        ws.path(),
        "vendor/bound.cdx.json",
        &supplier_bill(Some(&digest)),
    );
    write(ws.path(), "vendor/unbound-1.cdx.json", &supplier_bill(None));
    std::os::unix::fs::symlink(
        "unbound-1.cdx.json",
        ws.path().join("vendor/unbound.cdx.json"),
    )
    .expect("a link");
    let copy = |document: &str| {
        format!(
            "files:\n  - from: ./vendor/current\n    to: /usr/local/bin/current\n    \
             security_documents:\n      - {document}\n"
        )
    };
    passes(ws.path(), &copy("./vendor/unbound.cdx.json"));
    let invalid = expect_invalid_inputs(&config(ws.path(), &copy("./vendor/bound.cdx.json")));
    assert_eq!(
        invalid.problem,
        "a document about other bytes than the copy's"
    );
    assert!(
        invalid.expected.contains("the copy holds no file"),
        "{}",
        invalid.expected
    );
    assert!(invalid.found.contains(&digest), "{}", invalid.found);
}

#[test]
fn a_copy_whose_bytes_cannot_be_read_is_refused_before_its_document_is_held_to_them() {
    // Requirement: a copy's documents are held to the bytes it takes, so
    // bytes the check cannot read are refused, naming the file -- never a
    // document taken as of no bytes (roadmap M4.105). Technique: a
    // partition -- a file its owner cannot read, its mode declared, since
    // without one it is private on disk first. Oracle: the rule as written.
    let ws = atomos_testkit::directory!();
    program(ws.path());
    write(ws.path(), "vendor/unbound.cdx.json", &supplier_bill(None));
    let program = ws.path().join("vendor/program");
    chmod(&program, 0o000);
    let invalid = expect_invalid_inputs(&config(
        ws.path(),
        &format!(
            "{}    mode: \"0755\"\n",
            attached(&["./vendor/unbound.cdx.json"])
        ),
    ));
    // Put it back, or the workspace cannot be removed afterwards.
    chmod(&program, 0o644);
    assert_eq!(invalid.field, "files.from");
    assert_eq!(invalid.problem, "something inside the tree cannot be read");
    assert!(
        invalid.found.contains("vendor/program"),
        "{}",
        invalid.found
    );
}

#[test]
fn a_tree_s_document_is_held_to_each_of_its_files() {
    // Requirement: as above, for a tree: a document is bound where it names
    // one of its files, and refused where it names none of theirs; a link
    // in it is copied as a link, no bytes of its own, and is none of them.
    // Technique: partitions over a tree of two files and a link. Oracle:
    // R3; the copy's rule for links.
    let ws = atomos_testkit::directory!();
    fs::create_dir_all(ws.path().join("site/js")).expect("a tree");
    write(ws.path(), "site/index.html", "<h1>shop</h1>\n");
    write(ws.path(), "site/js/app.js", "start();\n");
    std::os::unix::fs::symlink("app.js", ws.path().join("site/js/latest.js")).expect("a link");
    write(
        ws.path(),
        "site.cdx.json",
        &supplier_bill(Some(&sha256(b"start();\n"))),
    );
    write(
        ws.path(),
        "other.cdx.json",
        &supplier_bill(Some(&sha256(b"stop();\n"))),
    );
    let tree = |document: &str| {
        format!(
            "files:\n  - from: ./site\n    to: /srv/site\n    recursive: true\n    \
             dot_files: false\n    security_documents:\n      - {document}\n"
        )
    };
    passes(ws.path(), &tree("./site.cdx.json"));
    let config = config(ws.path(), &tree("./other.cdx.json"));
    let invalid = expect_invalid_inputs(&config);
    assert!(
        invalid.expected.contains("one of the 2 files copied"),
        "{}",
        invalid.expected
    );
}

#[test]
fn a_supplier_s_document_of_no_format_read_is_refused_naming_those_read() {
    // Requirement: an unknown format is refused at its line, the accepted
    // ones named (brief securityattach); what is no file, or more than a
    // document is read to, is not read at all. Technique: partitions --
    // SPDX's JSON, text, a file that is not there, a directory; boundary
    // -- one byte more than the most read, a file whose bytes are never
    // there. Oracle: the rule as written.
    let ws = atomos_testkit::directory!();
    program(ws.path());
    write(
        ws.path(),
        "vendor/program.spdx.json",
        r#"{"spdxVersion": "SPDX-2.3"}"#,
    );
    write(ws.path(), "vendor/readme.txt", "a program\n");
    std::fs::create_dir_all(ws.path().join("vendor/a.cdx.json")).expect("a directory");
    let large = std::fs::File::create(ws.path().join("vendor/large.cdx.json")).expect("made");
    large
        .set_len(u64::try_from(atomos_security_documents::attachment::BYTES).expect("a size") + 1)
        .expect("a sparse file");
    for (document, problem) in [
        (
            "./vendor/program.spdx.json",
            "a document atomos does not read beside what a copy brings in",
        ),
        (
            "./vendor/readme.txt",
            "a document atomos does not read beside what a copy brings in",
        ),
        ("./vendor/gone.cdx.json", "the document cannot be read"),
        ("./vendor/a.cdx.json", "the document cannot be read"),
        ("./vendor/large.cdx.json", "the document cannot be read"),
    ] {
        let config = config(ws.path(), &attached(&[document]));
        let invalid = expect_invalid_inputs(&config);
        assert_eq!(invalid.problem, problem, "{document}");
        assert_eq!(invalid.location.line, 5, "{document}");
    }
    for (document, why) in [
        ("./vendor/a.cdx.json", "no regular file".to_owned()),
        (
            "./vendor/large.cdx.json",
            format!(
                "more than the {} bytes it is read to",
                atomos_security_documents::attachment::BYTES
            ),
        ),
    ] {
        let invalid = expect_invalid_inputs(&config(ws.path(), &attached(&[document])));
        assert!(invalid.found.ends_with(&why), "{}", invalid.found);
    }
    let config = config(ws.path(), &attached(&["./vendor/program.spdx.json"]));
    let invalid = expect_invalid_inputs(&config);
    assert!(
        invalid
            .expected
            .starts_with("CycloneDX JSON 1.4 to 1.7, or OpenVEX 0.2.0"),
        "{}",
        invalid.expected
    );
}

#[test]
fn a_supplier_s_document_naming_no_subject_is_refused() {
    // Requirement: a document naming no subject is refused at its line
    // (decision 0281, R3): a bill without `metadata.component`, and
    // statements none of which names the copy or a component its bills
    // declare (R4). Technique: the two partitions. Oracle: R3 and R4.
    let ws = atomos_testkit::directory!();
    program(ws.path());
    write(
        ws.path(),
        "vendor/unnamed.cdx.json",
        r#"{"bomFormat": "CycloneDX", "specVersion": "1.6",
            "components": [{"type": "library", "name": "a"}]}"#,
    );
    write(
        ws.path(),
        "vendor/elsewhere.openvex.json",
        &supplier_statements(r#"{"@id": "pkg:cargo/unrelated@9.9"}"#),
    );
    let unnamed = config(ws.path(), &attached(&["./vendor/unnamed.cdx.json"]));
    let invalid = expect_invalid_inputs(&unnamed);
    assert!(
        invalid.found.contains("names no subject"),
        "{}",
        invalid.found
    );
    let elsewhere = config(ws.path(), &attached(&["./vendor/elsewhere.openvex.json"]));
    let invalid = expect_invalid_inputs(&elsewhere);
    assert_eq!(
        invalid.problem,
        "statements that name no subject of the copy's"
    );
    assert_eq!(invalid.location.line, 5);
}

/// A project of one machine whose workload `shop` runs the image pinned by
/// `digest`, `sha256:<hex>`, with `documents`, written in
/// the test's directory `at` as the project's file.
fn workload_project(at: &Path, digest: &str, documents: &[&str]) -> PathBuf {
    let listed: String = documents
        .iter()
        .flat_map(|document| ["\n      - ", document])
        .collect();
    write(
        at,
        atomos_config::project::FILE,
        &format!(
            "name: office\ndomain: office.example.com\nnetworks:\n  - name: lan\n    \
             range: 192.168.10.0/24\n    subdomain: hq\nmachines:\n  - name: alpha\n    \
             instances: one\nworkloads:\n  - name: shop\n    \
             image: registry.example.org/shop@{digest}\n    memory: 64MiB\n    \
             security_documents:{listed}\n"
        ),
    )
}

/// The input check of the workload of the project at `file`, as
/// `atomos validate` runs it beside the project's file.
fn workload_checked(file: &Path) -> Result<(), Error> {
    let source = fs::read_to_string(file).expect("the project's file");
    let display = file.display().to_string();
    let project = atomos_config::project::read(atomos_config::project::FILE, &source)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    inputs::workload_documents(
        &display,
        file.parent().expect("a directory"),
        &project.workloads[0],
    )
}

/// The refusal of the workload's documents of the project at `file`.
fn workload_refused(file: &Path) -> atomos_config::error::Invalid {
    match workload_checked(file) {
        Err(Error::Invalid(invalid)) => *invalid,
        Err(other) => panic!("refused otherwise: {}", atomos_error::said(&other)),
        Ok(()) => panic!("taken"),
    }
}

#[test]
fn a_workload_s_documents_are_held_to_the_digest_its_image_is_pinned_by() {
    // Requirement: `security_documents` is one key on every subject the
    // brief allows, a workload's image by its digest among them, with the
    // copy's check: a document naming the image's digest or none is taken,
    // one naming another is refused naming both, statements naming neither
    // the image nor a component of a bill of its are refused, and a file
    // that is no document or cannot be read is refused at its line
    // (decision 0281, R3 and R4; the coordinator's answer of 2026-12-27).
    // Technique: decision table -- bound, unbound, other bytes, statements
    // of it and of nothing of it, unread, of no format. Oracle: R3 and R4
    // as written; the digests by `sha256sum`'s rule.
    let ws = atomos_testkit::directory!();
    let digest = sha256(b"the image's manifest\n");
    let pinned = format!("sha256:{digest}");
    fs::create_dir_all(ws.path().join("vendor")).expect("a directory");
    write(
        ws.path(),
        "vendor/bound.cdx.json",
        &supplier_bill(Some(&digest)),
    );
    write(ws.path(), "vendor/unbound.cdx.json", &supplier_bill(None));
    let before = sha256(b"the version before\n");
    write(
        ws.path(),
        "vendor/before.cdx.json",
        &supplier_bill(Some(&before)),
    );
    write(
        ws.path(),
        "vendor/of-it.openvex.json",
        &supplier_statements(&format!(
            r#"{{"@id": "shop", "hashes": {{"sha-256": "{digest}"}}}}"#
        )),
    );
    write(
        ws.path(),
        "vendor/elsewhere.openvex.json",
        &supplier_statements(r#"{"@id": "pkg:cargo/unrelated@9.9"}"#),
    );
    write(ws.path(), "vendor/notes.txt", "not a document");
    let taken = workload_project(
        ws.path(),
        &pinned,
        &[
            "./vendor/bound.cdx.json",
            "vendor/unbound.cdx.json",
            "./vendor/of-it.openvex.json",
        ],
    );
    workload_checked(&taken).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

    let other = workload_refused(&workload_project(
        ws.path(),
        &pinned,
        &["./vendor/before.cdx.json"],
    ));
    assert_eq!(other.field, "workloads.security_documents");
    assert_eq!(other.location.line, 15);
    assert_eq!(
        other.problem,
        "a document about other bytes than the image's"
    );
    assert_eq!(
        other.expected,
        format!("a document naming the image's digest, sha256:{digest}, or none")
    );
    assert!(other.found.contains(&before), "{}", other.found);

    let elsewhere = workload_refused(&workload_project(
        ws.path(),
        &pinned,
        &["./vendor/elsewhere.openvex.json"],
    ));
    assert_eq!(
        elsewhere.problem,
        "statements that name no subject of the image's"
    );
    assert!(
        elsewhere
            .found
            .ends_with("none of its statements names the image or a component of it"),
        "{}",
        elsewhere.found
    );

    let unread = workload_refused(&workload_project(
        ws.path(),
        &pinned,
        &["./vendor/missing.cdx.json"],
    ));
    assert_eq!(unread.problem, "the document cannot be read");
    assert_eq!(
        unread.remedy,
        "paths are relative to the project's file, as a workload's `dashboards` are"
    );
    let unknown = workload_refused(&workload_project(
        ws.path(),
        &pinned,
        &["./vendor/notes.txt"],
    ));
    assert_eq!(
        unknown.problem,
        "a document atomos does not read beside what a workload's image brings in"
    );
    assert!(
        unknown.remedy.ends_with("hold to the image"),
        "{}",
        unknown.remedy
    );
}

#[test]
fn a_workload_whose_image_no_digest_pins_holds_only_documents_naming_none() {
    // Requirement: the check of a workload's documents holds them to the
    // digest its image is pinned by; a workload handed to it whose image a
    // tag names -- one the project's reading would have refused -- has no
    // digest, so a document naming one is refused and one naming none is
    // taken (decision 0281, R3). Technique: a partition -- the image named
    // by a tag, a document bound and one unbound. Oracle: R3 as written.
    let ws = atomos_testkit::directory!();
    let digest = sha256(b"the image's manifest\n");
    fs::create_dir_all(ws.path().join("vendor")).expect("a directory");
    write(
        ws.path(),
        "vendor/bound.cdx.json",
        &supplier_bill(Some(&digest)),
    );
    write(ws.path(), "vendor/unbound.cdx.json", &supplier_bill(None));
    let tagged = |document: &str| {
        let file = workload_project(ws.path(), &format!("sha256:{digest}"), &[document]);
        let source = fs::read_to_string(&file).expect("the project's file");
        let mut project = atomos_config::project::read(atomos_config::project::FILE, &source)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut workload = project.workloads.remove(0);
        workload.image.value = "registry.example.org/shop:1.0".to_owned();
        inputs::workload_documents(
            &file.display().to_string(),
            file.parent().expect("a directory"),
            &workload,
        )
    };
    tagged("vendor/unbound.cdx.json")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    match tagged("vendor/bound.cdx.json") {
        Err(Error::Invalid(invalid)) => {
            assert_eq!(invalid.field, "workloads.security_documents");
            assert_eq!(
                invalid.problem,
                "a document about other bytes than the image's"
            );
        }
        Err(other) => panic!("refused otherwise: {}", atomos_error::said(&other)),
        Ok(()) => panic!("taken"),
    }
}

#[test]
fn a_workload_s_document_named_twice_is_refused_at_its_line() {
    // Requirement: a workload's documents are each a source of the
    // project's, named once, as a copy's are (decision 0281, R3).
    // Technique: a partition -- one path written two ways. Oracle: the
    // copy's rule, as written.
    let ws = atomos_testkit::directory!();
    let file = workload_project(
        ws.path(),
        &format!("sha256:{}", "cd".repeat(32)),
        &["./vendor/a.cdx.json", "vendor/a.cdx.json"],
    );
    let source = fs::read_to_string(&file).expect("the project's file");
    match atomos_config::project::read(atomos_config::project::FILE, &source) {
        Err(Error::Invalid(invalid)) => {
            assert_eq!(invalid.field, "workloads.security_documents");
            assert_eq!(invalid.problem, "a document named twice");
            assert_eq!(invalid.location.line, 16);
        }
        Err(other) => panic!("refused otherwise: {}", atomos_error::said(&other)),
        Ok(_) => panic!("taken"),
    }
}
