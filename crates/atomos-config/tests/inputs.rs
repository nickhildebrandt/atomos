// SPDX-License-Identifier: Apache-2.0

//! Level three of the check step: the inputs the configuration names.
//!
//! These tests write real files, because that is the whole point of the level:
//! it is the only part that looks at the machine rather than at the text.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use atomos_config::error::Error;
use atomos_config::inputs;
use atomos_testkit::git_index;

/// A directory of its own per test, so they can run in parallel, in a
/// checkout of its own whose index records nothing until the test says
/// what Git records (`git_index::Checkout`): never the index of the
/// checkout the tests are built in.
struct Workspace(git_index::Checkout);

impl Workspace {
    fn new(name: &str) -> Self {
        Self(git_index::Checkout::new(
            Path::new(env!("CARGO_TARGET_TMPDIR")),
            &format!("atomos-inputs-{name}-"),
        ))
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
    let config = ws.config("files:\n  - from: ./motd\n    to: /etc/motd.d/office\n");
    check(&config).expect("the source exists");
}

#[test]
fn a_missing_source_fails_at_the_line_it_was_written_on() {
    let ws = Workspace::new("missing");
    let config = ws.config("files:\n  - from: ./mtod\n    to: /etc/motd.d/office\n");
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
    let config = ws.config("files:\n  - from: ./nope\n    to: /etc/motd.d/office\n");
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

/// Requirement: archreview-r16 R16-5 (review finding 3, "and above") -- a
/// file deep in a tree landing above systemd's directories is refused as
/// one copied alone there, and a directory there is no harm: the tree's
/// own files below it are held to the rules where they land. Technique:
/// equivalence partitioning -- a file above, a directory above with a file
/// beside systemd's directories. Oracle: the copy of one file to the same
/// place (`files.to`), refused.
#[test]
fn a_tree_that_would_land_a_file_above_systemd_s_directories_is_refused() {
    let ws = Workspace::new("tree-above-systemd");
    fs::create_dir_all(ws.path().join("over/lib")).expect("create dirs");
    fs::write(ws.path().join("over/lib/systemd"), "x").expect("write");
    let invalid = expect_invalid_inputs(&ws.config(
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
    ws.passes(
        "files:\n  - from: ./beside\n    to: /etc\n    \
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
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the directory it just made to provoke a refusal"
    )]
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).expect("chmod");

    let body = "files:\n  - from: ./stuff\n    to: /etc/stuff\n    \
                recursive: true\n    dot_files: ";
    let without = check(&ws.config(&format!("{body}false\n")));
    let with = check(&ws.config(&format!("{body}true\n")));

    // Put it back before anything can fail, or the workspace cannot be
    // removed afterwards.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own directory again for cleanup"
    )]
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
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test gives the file it just wrote an ordinary mode"
    )]
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).expect("chmod");
    let config =
        ws.config("files:\n  - from: ./app.conf\n    to: /etc/app.conf\n    mode: \"0600\"\n");
    check(&config).expect("nothing to object to");
}

/// Verifies: REQ-RESOURCE-84. Technique: partition -- a file that is
/// there, one that is not.
#[test]
fn an_absolute_source_is_refused_though_the_file_is_there() {
    // A configuration takes no file from the build machine
    // (D-20261224-1424-2): level one refuses the spelling before anything
    // on the machine is looked at, there or not.
    let ws = Workspace::new("absolute");
    let file = ws.write("shared.conf", "x");
    for from in [
        file.display().to_string(),
        "/nonexistent/atomos/shared.conf".to_owned(),
    ] {
        let source =
            format!("files:\n  - from: {from}\n    to: /etc/shared.conf\n    mode: \"0644\"\n");
        let Err(Error::Invalid(invalid)) =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", &source)
        else {
            panic!("{from} is no file of the project");
        };
        assert_eq!(invalid.field, "files.from", "{from}");
        assert_eq!(
            invalid.problem, "a source on the build machine, outside the project",
            "{from}"
        );
        assert!(invalid.remedy.contains("vault"), "{}", invalid.remedy);
    }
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
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the directory it just made to provoke a refusal"
    )]
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).expect("chmod");

    let invalid = expect_invalid_inputs(&ws.config(
        "files:\n  - from: ./stuff\n    to: /etc/stuff\n    \
         recursive: true\n    dot_files: false\n    mode: \"0644\"\n",
    ));

    // Put it back, or the workspace cannot be removed afterwards.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own directory again for cleanup"
    )]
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
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the directory it just made to provoke a refusal"
    )]
    fs::set_permissions(&listed, fs::Permissions::from_mode(0o444)).expect("chmod");

    let invalid = expect_invalid_inputs(&ws.config(
        "files:\n  - from: ./stuff\n    to: /etc/stuff\n    \
         recursive: true\n    dot_files: false\n    mode: \"0644\"\n",
    ));

    // Put it back, or the workspace cannot be removed afterwards.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own directory again for cleanup"
    )]
    fs::set_permissions(&listed, fs::Permissions::from_mode(0o755)).expect("chmod back");

    assert_eq!(invalid.problem, "something inside the tree cannot be read");
    assert!(invalid.found.contains("listed/inside"), "{}", invalid.found);
}

/// Set a path's permission bits, without following a link.
fn chmod(path: &Path, mode: u32) {
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test sets the modes of its own workspace's fixtures"
    )]
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

/// Verifies: REQ-RESOURCE-84. Technique: fault-injection -- a link out
/// on the way, with a mode and without.
#[test]
fn a_link_out_of_the_project_on_the_way_to_a_source_is_refused_whatever_its_mode() {
    // `./outside/token` is spelled like a file of the project; through the
    // link it is the absolute path level one refuses (D-20261224-1424-2),
    // and is judged where it leads, not by how it is written -- with a mode
    // declared or without.
    let ws = Workspace::new("link-out");
    let elsewhere = Workspace::new("link-out-elsewhere");
    let token = elsewhere.write("token", "secret\n");
    chmod(&token, 0o644);
    std::os::unix::fs::symlink(elsewhere.path(), ws.path().join("outside")).expect("link");

    for mode in ["", "    mode: \"0600\"\n"] {
        let invalid = expect_invalid_inputs(&ws.config(&format!(
            "files:\n  - from: ./outside/token\n    to: /etc/app/token\n{mode}"
        )));
        assert_eq!(invalid.field, "files.from", "{mode}");
        assert_eq!(
            invalid.problem, "a source whose links lead out of the project",
            "{mode}"
        );
        assert!(
            invalid.found.contains(&format!(
                "the link outside names {}",
                elsewhere.path().display()
            )),
            "the message names the link and where it leads: {}",
            invalid.found
        );
        assert!(
            invalid.remedy.contains("no file from the build machine")
                && invalid.remedy.contains("vault"),
            "both ways are said: {}",
            invalid.remedy
        );
        // And what the vault gives a file today and next (the coordinator's
        // ruling (b), 2026-12-29): a credential, then a `files` entry laid
        // at its path in memory.
        assert!(
            invalid.remedy.contains("as a credential today")
                && invalid.remedy.contains("whose source is the vault")
                && invalid.remedy.contains("comes next"),
            "{}",
            invalid.remedy
        );
    }
}

/// Verifies: REQ-RESOURCE-84. Technique: fault-injection -- a tree's
/// root linked out, with a mode and without.
#[test]
fn a_tree_named_through_a_link_out_of_the_project_is_refused_whatever_its_mode() {
    // A tree is walked where its root leads, so that is where it is judged.
    let ws = Workspace::new("tree-link-out");
    let elsewhere = Workspace::new("tree-link-out-elsewhere");
    elsewhere.write("index.html", "page");
    chmod(elsewhere.path(), 0o755);
    std::os::unix::fs::symlink(elsewhere.path(), ws.path().join("site")).expect("link");
    let body = "files:\n  - from: ./site\n    to: /srv/site\n    recursive: true\n    \
                dot_files: false\n";

    for written in [body.to_owned(), format!("{body}    mode: \"0644\"\n")] {
        let invalid = expect_invalid_inputs(&ws.config(&written));
        assert_eq!(
            invalid.problem, "a source whose links lead out of the project",
            "{written}"
        );
    }
}

/// Verifies: REQ-RESOURCE-84. Technique: partition of the links on a
/// source's way -- one naming an absolute path that leads back into the
/// project, one relative that climbs out of it and back in -- for a file,
/// a tree and a test's file. Oracle: the one rule every reader of a
/// project's file holds, the rule a variable's file is opened by
/// (`RESOLVE_BENEATH`, openat2(2)): where such a link leads depends on the
/// computer the project lies on, inside its checkout here and elsewhere on
/// the next, so it is refused though it ends inside the project here.
#[test]
fn a_link_naming_an_absolute_path_or_climbing_out_and_back_is_refused_for_every_source() {
    let ws = Workspace::new("link-absolute");
    fs::create_dir(ws.path().join("real")).expect("mkdir");
    ws.write("real/motd", "hello\n");
    std::os::unix::fs::symlink(ws.path().join("real"), ws.path().join("inward")).expect("link");
    let name = ws.path().file_name().expect("a name").to_string_lossy();
    std::os::unix::fs::symlink(format!("../{name}/real"), ws.path().join("around")).expect("link");

    for (link, said) in [
        ("inward", "the link inward names"),
        ("around", "climbs above the directory"),
    ] {
        let named = [
            (
                format!("files:\n  - from: ./{link}/motd\n    to: /etc/motd\n"),
                "files.from",
            ),
            (
                format!(
                    "files:\n  - from: ./{link}\n    to: /srv/real\n    recursive: true\n    \
                     dot_files: false\n"
                ),
                "files.from",
            ),
            (importing(&format!("{link}/motd"), ""), "tests.files.from"),
        ];
        for (body, field) in named {
            let invalid = expect_invalid_inputs(&ws.config(&body));
            assert_eq!(invalid.field, field, "{body}");
            assert_eq!(
                invalid.problem, "a source whose links lead out of the project",
                "{body}"
            );
            assert!(invalid.found.contains(said), "{body}: {}", invalid.found);
        }
    }
    ws.passes("files:\n  - from: ./real/motd\n    to: /etc/motd\n");
}

/// Verifies: REQ-RESOURCE-84. Technique: partition of the paths the one
/// rule of every reader walks -- plain, through a relative link inside,
/// absolute, climbing by `..` and by a link, through a link naming an
/// absolute path, a link not followed at its end, links in a loop, a part
/// not there, a file on the way, a directory that cannot be read; boundary
/// at the last part, followed or not. Oracle: openat2(2)'s
/// `RESOLVE_BENEATH`, which refuses an absolute link and a climb above the
/// directory wherever they would end, and `path_resolution(7)`'s 40 links.
#[test]
fn a_path_is_inside_its_directory_through_relative_links_alone() {
    let ws = Workspace::new("inside");
    fs::create_dir(ws.path().join("real")).expect("mkdir");
    ws.write("real/motd", "hello\n");
    ws.write("plain", "x\n");
    std::os::unix::fs::symlink("real", ws.path().join("alias")).expect("link");
    std::os::unix::fs::symlink("..", ws.path().join("up")).expect("link");
    std::os::unix::fs::symlink(ws.path().join("real"), ws.path().join("away")).expect("link");
    std::os::unix::fs::symlink("again", ws.path().join("again")).expect("link");
    let base = ws.path();
    let walked = |path: &str, follow_last: bool| inputs::inside(base, Path::new(path), follow_last);

    for (path, follow_last, there) in [
        ("plain", true, "plain"),
        ("./real/./motd", true, "real/motd"),
        ("alias/motd", false, "real/motd"),
        ("alias", true, "real"),
        ("alias", false, "alias"),
        ("away", false, "away"),
        ("missing/motd", true, "missing/motd"),
        ("plain/motd", true, "plain/motd"),
        ("real/../plain", true, "plain"),
    ] {
        assert_eq!(
            walked(path, follow_last).map_err(|outside| atomos_error::said(&outside)),
            Ok(base.join(there)),
            "{path}, the last followed: {follow_last}"
        );
    }
    let refused = |path: &str, follow_last: bool| {
        atomos_error::said(&walked(path, follow_last).expect_err(path))
    };
    assert_eq!(
        refused("/etc/motd", true),
        "/etc/motd is an absolute path, a file of the build machine"
    );
    assert_eq!(
        refused("../plain", true),
        "../plain climbs above the directory it is named from"
    );
    assert_eq!(
        refused("up/plain", false),
        "up climbs above the directory it is named from"
    );
    assert!(
        refused("away/motd", false).starts_with(&format!(
            "the link away names {}, an absolute path",
            base.join("real").display()
        )),
        "{}",
        refused("away/motd", false)
    );
    assert_eq!(
        refused("again", true),
        "again is reached through more than 40 links"
    );

    let closed = ws.path().join("closed");
    fs::create_dir(&closed).expect("mkdir");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the directory this test made, closed to provoke"
    )]
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).expect("chmod");
    let unread = walked("closed/motd", true);
    // Put it back before anything can fail, or the workspace cannot be
    // removed afterwards.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the directory this test made, opened again"
    )]
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).expect("chmod back");
    let said = atomos_error::said(&unread.expect_err("a directory that cannot be read"));
    assert!(said.starts_with("closed/motd cannot be read: "), "{said}");
}

#[test]
fn a_link_that_stays_in_the_project_or_is_copied_as_a_link_passes() {
    // A link on the way that leads to another directory of the project keeps
    // the source in it. A link named as the source is copied as a link --
    // whatever it points at, no bytes of it reach the image -- so where it
    // points is no mode's business. Both lead inside the project.
    let ws = Workspace::new("link-in");
    ws.write("token", "secret\n");
    fs::create_dir(ws.path().join("real")).expect("mkdir");
    ws.write("real/motd", "hello\n");
    std::os::unix::fs::symlink("real", ws.path().join("alias")).expect("link");
    std::os::unix::fs::symlink("token", ws.path().join("pointer")).expect("link");

    ws.passes("files:\n  - from: ./alias/motd\n    to: /etc/motd.d/office\n");
    ws.passes("files:\n  - from: pointer\n    to: /etc/pointer\n");
}

#[test]
fn a_link_copied_as_a_link_that_leads_out_of_the_project_is_refused() {
    // Decision 0375, the coordinator's ruling on the review's decision 7 --
    // requirement: one rule for the build and the version: a link the build
    // copies as a link leads inside the project, so that a project that
    // builds always has a version. Technique: partition over where a copied
    // link lies and leads -- named as the source, walked in a tree; leading
    // by an absolute target, by climbing out, by a chain of links each
    // inside by its words; inside; in a tree that lies outside the project;
    // a dot file the copy leaves out. Oracle: path_resolution(7), the
    // refusal naming the link and its target.
    let ws = Workspace::new("link-leads-out");
    fs::create_dir_all(ws.path().join("site/p/q")).expect("mkdir");
    fs::create_dir(ws.path().join("z")).expect("mkdir");
    ws.write("site/index.html", "<p>\n");
    std::os::unix::fs::symlink("index.html", ws.path().join("site/home")).expect("link");
    std::os::unix::fs::symlink("/etc/passwd", ws.path().join("away")).expect("link");
    let tree = "files:\n  - from: site\n    to: /srv/site\n    recursive: true\n    dot_files: \
                false\n";
    ws.passes(tree);

    let invalid = expect_invalid_inputs(&ws.config("files:\n  - from: away\n    to: /etc/away\n"));
    assert_eq!(invalid.field, "files.from");
    assert_eq!(invalid.problem, "a link that leads out of the project");
    assert!(
        invalid
            .found
            .ends_with("away is a link to \"/etc/passwd\", which leads out of the project"),
        "{}",
        invalid.found
    );

    std::os::unix::fs::symlink("../../../z", ws.path().join("site/p/q/b")).expect("link");
    for (link, target) in [
        ("site/p/q/passwd", "/etc/passwd"),
        ("site/p/up", "../../.."),
        // The review's chain: `b` leads to `z`, inside, and `a`'s `..`s
        // climb from there, out.
        ("site/p/q/a", "b/../../.."),
    ] {
        std::os::unix::fs::symlink(target, ws.path().join(link)).expect("link");
        let invalid = expect_invalid_inputs(&ws.config(tree));
        assert_eq!(
            invalid.problem, "a link that leads out of the project",
            "{link}"
        );
        assert!(
            invalid.found.ends_with(&format!(
                "{link} is a link to {target:?}, which leads out of the project"
            )),
            "{}",
            invalid.found
        );
        fs::remove_file(ws.path().join(link)).expect("taken away");
    }
    ws.passes(tree);

    // A dot file the copy leaves out is no copy's link.
    std::os::unix::fs::symlink("/etc", ws.path().join("site/.hidden")).expect("link");
    ws.passes(tree);
    let invalid = expect_invalid_inputs(&ws.config(&tree.replace("false", "true")));
    assert!(
        invalid.found.contains(".hidden is a link to \"/etc\""),
        "{}",
        invalid.found
    );
    fs::remove_file(ws.path().join("site/.hidden")).expect("taken away");

    // A tree that lies outside the project is no source at all since every
    // file a configuration names is the project's (REQ-RESOURCE-84): its
    // links are never walked, the way to it is refused first. A source
    // named by an absolute path is refused at level one
    // (`an_absolute_source_is_refused_though_the_file_is_there`).
    let elsewhere = Workspace::new("link-leads-out-elsewhere");
    elsewhere.write("index.html", "page");
    chmod(elsewhere.path(), 0o755);
    std::os::unix::fs::symlink("/etc", elsewhere.path().join("etc")).expect("link");
    std::os::unix::fs::symlink(elsewhere.path(), ws.path().join("shared")).expect("link");
    let invalid = expect_invalid_inputs(&ws.config(
        "files:\n  - from: shared\n    to: /srv/shared\n    recursive: true\n    dot_files: \
         false\n    mode: \"0644\"\n",
    ));
    assert_eq!(
        invalid.problem,
        "a source whose links lead out of the project"
    );
}

#[test]
fn a_copied_link_whose_way_cannot_be_read_is_said_by_its_path() {
    // Technique: fault injection -- a link in a copied tree whose target
    // lies below a directory nobody may enter; oracle: the check reads
    // what the build would, and says what it cannot read with the link's
    // path.
    let ws = Workspace::new("link-unreadable");
    fs::create_dir(ws.path().join("locked")).expect("mkdir");
    fs::create_dir(ws.path().join("site")).expect("mkdir");
    std::os::unix::fs::symlink("../locked/inner", ws.path().join("site/pointer")).expect("link");
    chmod(&ws.path().join("locked"), 0o000);
    let refused = check(&ws.config(
        "files:\n  - from: site\n    to: /srv/site\n    recursive: true\n    dot_files: false\n",
    ));
    chmod(&ws.path().join("locked"), 0o755);
    let invalid = match refused {
        Err(Error::Invalid(invalid)) => invalid,
        Err(other) => panic!("expected an input error: {}", atomos_error::said(&other)),
        Ok(()) => panic!("expected the link to be refused"),
    };
    assert_eq!(invalid.problem, "something inside the tree cannot be read");
    assert!(
        invalid.found.contains("site/pointer: "),
        "{}",
        invalid.found
    );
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
        // Git records nothing of it, and the remedy says the two ways on:
        // a mode, or the file added to Git, which a person's own checkout
        // under 077 (REQ-PERM-295) is judged by.
        assert!(
            invalid
                .remedy
                .contains("declare the mode you mean, or add it to Git"),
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

// --- what Git records (roadmap M2.42) ----------------------------------------
//
// The coordinator's ruling of 2027-01-01 on archreview-r186 R186-8 (a): a
// source Git records -- a file the index of its checkout holds, a directory
// it holds a file below -- is judged by what Git records, never by its mode
// on disk; one Git does not record, by its mode on disk, as before. Each
// checkout's index is the test kit's writer's (`atomos_testkit::git_index`),
// which the reader's own tests hold to indexes Git wrote; no test runs `git`.

/// Verifies: REQ-PERM-33. Technique: partition. Oracle: specification.
///
/// The tests' own checkout: a workspace lies below a checkout of its own,
/// whose index records nothing -- never the index of the checkout the tests
/// are built in, which may be split, sparse or another's -- and a private
/// file there is refused as one that index does not record.
#[test]
fn a_test_s_workspace_lies_in_a_checkout_of_its_own_that_records_nothing() {
    let ws = Workspace::new("own-checkout");
    let top = ws.path().parent().expect("its checkout's top");
    assert_eq!(
        fs::read(top.join(".git/index")).expect("the test's own index"),
        git_index::written(&[], 2)
    );
    chmod(&ws.write("key", "key\n"), 0o600);
    let invalid = expect_invalid_inputs(&ws.config("files:\n  - from: ./key\n    to: /etc/key\n"));
    assert!(
        invalid
            .remedy
            .contains("its checkout's index records nothing of it"),
        "{}",
        invalid.remedy
    );
}

/// The checkout of the ruling: what a person's own program makes under the
/// mask 077 (REQ-PERM-295) -- each file `0600`, the script `0700`, each
/// directory `0700` -- with the index that records `motd`, `hook` executable
/// and the tree `site`; and `tests/readings.csv`, a test's file.
fn checked_out_under_077(ws: &Workspace) {
    checked_out_under(ws, 0o077);
}

/// [`checked_out_under_077`]'s checkout, as a checkout under the mask
/// `umask` makes it: each file `0666`, the script and each directory `0777`,
/// less what the mask keeps.
fn checked_out_under(ws: &Workspace, umask: u32) {
    for directory in ["site", "site/keys", "tests"] {
        fs::create_dir_all(ws.path().join(directory)).expect("mkdir");
    }
    for (name, made) in [
        ("motd", 0o666),
        ("hook", 0o777),
        ("site/index.html", 0o666),
        ("site/keys/host", 0o666),
        ("tests/readings.csv", 0o666),
    ] {
        chmod(&ws.write(name, "checked out\n"), made & !umask);
    }
    for directory in ["site/keys", "site", "tests"] {
        chmod(&ws.path().join(directory), 0o777 & !umask);
    }
    atomos_testkit::git_index::recorded(
        ws.path(),
        &[
            ("motd", git_index::FILE),
            ("hook", git_index::EXECUTABLE),
            ("site/index.html", git_index::FILE),
            ("site/keys/host", git_index::FILE),
            ("tests/readings.csv", git_index::FILE),
        ],
    );
}

/// The copies of [`checked_out_under_077`]'s checkout, none with a mode:
/// the two files named, and the tree.
const COPIES_UNDER_077: &str = "files:\n  - from: ./motd\n    to: /etc/motd\n  - from: ./hook\n    \
                                to: /usr/local/bin/hook\n  - from: ./site\n    to: /srv/site\n    \
                                recursive: true\n    dot_files: false\n";

/// Verifies: REQ-PERM-301. Technique: partition. Oracle: specification.
///
/// A file, an executable and a tree Git records, each private on disk,
/// named and in a tree, and a test's file: taken, as the ruling says -- and
/// taken alike under the masks a person's checkout is made under, `022`,
/// `027` and `077`, whatever each leaves on disk.
#[test]
fn a_checkout_under_umask_077_is_taken_by_what_git_records() {
    for umask in [0o022, 0o027, 0o077] {
        let ws = Workspace::new(&format!("recorded-{umask:03o}"));
        checked_out_under(&ws, umask);
        ws.passes(COPIES_UNDER_077);
        ws.passes(&importing("./tests/readings.csv", ""));
    }
}

/// Verifies: REQ-PERM-33. Technique: partition. Oracle: specification.
///
/// Beside what Git records, a file and a directory it does not, private on
/// disk, named, and one of each in a tree Git records: today's refusal, its
/// problem line, and the remedy naming why Git records nothing of it.
#[test]
fn an_untracked_source_private_on_disk_is_refused_as_before() {
    let ws = Workspace::new("untracked-077");
    checked_out_under_077(&ws);
    // `ssh-keygen`'s key (docs/modules/files.md), never added to Git, and a
    // directory of its.
    chmod(&ws.write("id_ed25519", "key\n"), 0o600);
    fs::create_dir(ws.path().join("secrets")).expect("mkdir");
    chmod(&ws.write("secrets/token", "token\n"), 0o644);
    chmod(&ws.path().join("secrets"), 0o700);

    for (copy, (path, what, on_disk), (mend, unrecorded)) in [
        (
            "  - from: ./id_ed25519\n    to: /etc/key\n",
            ("id_ed25519", "file", "0600"),
            (
                "add it to Git",
                "its checkout's index records nothing of it",
            ),
        ),
        (
            "  - from: ./secrets\n    to: /etc/secrets\n    recursive: true\n    dot_files: false\n",
            ("secrets", "directory", "0700"),
            (
                "add a file below it to Git",
                "its checkout's index records no file below it",
            ),
        ),
    ] {
        let invalid = expect_invalid_inputs(&ws.config(&format!("{COPIES_UNDER_077}{copy}")));
        assert_eq!(invalid.field, "files.mode", "{path}");
        assert_eq!(
            invalid.problem,
            "a source private on disk without a declared mode"
        );
        assert!(
            invalid
                .found
                .ends_with(&format!("{path} is a {what} at {on_disk} on disk")),
            "{}",
            invalid.found
        );
        assert!(
            invalid.remedy.starts_with(&format!(
                "this {what} is private on disk; declare the mode you mean, or {mend}"
            )),
            "{}",
            invalid.remedy
        );
        assert!(invalid.remedy.contains(unrecorded), "{}", invalid.remedy);
    }

    // In a tree Git records: a key left beside the pages, and a directory
    // of nothing Git records.
    chmod(&ws.write("site/keys/new", "key\n"), 0o600);
    let invalid = expect_invalid_inputs(&ws.config(COPIES_UNDER_077));
    assert!(
        invalid
            .found
            .ends_with("site/keys/new is a file at 0600 on disk"),
        "{}",
        invalid.found
    );
    fs::remove_file(ws.path().join("site/keys/new")).expect("rm");
    fs::create_dir(ws.path().join("site/drafts")).expect("mkdir");
    chmod(&ws.path().join("site/drafts"), 0o700);
    let invalid = expect_invalid_inputs(&ws.config(COPIES_UNDER_077));
    assert!(
        invalid
            .found
            .ends_with("site/drafts is a directory at 0700 on disk"),
        "{}",
        invalid.found
    );

    // A test's file Git does not record, as a copy's.
    chmod(&ws.write("tests/private.csv", "4,2\n"), 0o600);
    let invalid = expect_invalid_inputs(&ws.config(&importing("./tests/private.csv", "")));
    assert_eq!(invalid.field, "tests.files.mode");
    assert!(
        invalid.remedy.contains("or add it to Git"),
        "{}",
        invalid.remedy
    );
}

/// Verifies: REQ-PERM-301. Technique: partition. Oracle: specification.
///
/// A file Git records, each way, a regular file where the index records a
/// link, one it does not record, and a directory where the index holds
/// something below and nothing: as the index records each.
#[test]
fn what_git_records_of_a_place_is_the_one_version_its_index_holds() {
    use atomos_config::inputs::{Recorded, Tracking, Untracked};

    let ws = Workspace::new("recorded-places");
    for directory in ["site", "empty"] {
        fs::create_dir(ws.path().join(directory)).expect("mkdir");
    }
    for name in ["motd", "hook", "greeting", "site/page", "loose"] {
        ws.write(name, "x\n");
    }
    atomos_testkit::git_index::recorded(
        ws.path(),
        &[
            ("motd", git_index::FILE),
            ("hook", git_index::EXECUTABLE),
            ("greeting", git_index::LINK),
            ("site/page", git_index::FILE),
        ],
    );
    let top = fs::canonicalize(ws.path()).expect("the checkout's place");
    let recorded = Recorded::default();
    assert!(matches!(
        recorded.file(&top.join("motd")),
        Tracking::File { executable: false }
    ));
    assert!(matches!(
        recorded.file(&top.join("hook")),
        Tracking::File { executable: true }
    ));
    // A regular file where Git records a link is no file Git records.
    for unrecorded in ["greeting", "loose", "site"] {
        assert!(
            matches!(
                recorded.file(&top.join(unrecorded)),
                Tracking::Untracked(Untracked::Unrecorded)
            ),
            "{unrecorded}"
        );
    }
    assert!(matches!(
        recorded.directory(&top.join("site")),
        Tracking::Directory
    ));
    assert!(matches!(recorded.directory(&top), Tracking::Directory));
    assert!(matches!(
        recorded.directory(&top.join("empty")),
        Tracking::Untracked(Untracked::Unrecorded)
    ));
}

/// Verifies: REQ-PERM-33. Technique: partition. Oracle: specification.
///
/// A directory no checkout holds: its sources judged by the disk's mode,
/// as before.
#[test]
fn a_source_in_no_checkout_is_judged_by_its_mode_on_disk() {
    use atomos_config::inputs::{Recorded, Tracking, Untracked};

    // The system's temporary directory, where no test's checkout lies, and
    // which lies in none: what the case needs is checked first.
    let outside = tempfile::Builder::new()
        .prefix("atomos-inputs-outside-")
        .tempdir()
        .expect("a directory of the test's own");
    let place = fs::canonicalize(outside.path()).expect("its place");
    assert!(
        matches!(
            Recorded::default().directory(&place),
            Tracking::Untracked(Untracked::Outside)
        ),
        "{} lies in a checkout: the case needs a directory that lies in none",
        place.display()
    );
    let token = outside.path().join("token");
    fs::write(&token, "secret\n").expect("write");
    chmod(&token, 0o600);
    let config = outside.path().join("gw.atomos.yaml");
    fs::write(&config, "files:\n  - from: ./token\n    to: /etc/token\n").expect("write");
    let Err(Error::Invalid(invalid)) = check(&config) else {
        panic!("a private file in no checkout is refused");
    };
    assert!(
        invalid.remedy.contains("it lies in no Git checkout"),
        "{}",
        invalid.remedy
    );
    chmod(&token, 0o644);
    check(&config).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Verifies: REQ-PERM-33, REQ-BUILD-811. Technique: fault-injection. Oracle: specification.
///
/// An index cut short, one with a wrong trailer, one of another format, a
/// `.git` file naming nothing, one naming a directory that is not there,
/// one naming a directory another owns: an index that is not read records
/// nothing, and the refusal says which file was not read, and why.
#[test]
fn an_index_that_is_not_read_records_nothing_and_the_refusal_says_why() {
    let ws = Workspace::new("index-unread");
    checked_out_under_077(&ws);
    let index = ws.path().join(".git/index");
    let written = fs::read(&index).expect("the index");
    let mut changed = written.clone();
    changed[40] ^= 0x01;
    let body = "files:\n  - from: ./motd\n    to: /etc/motd\n";
    for (bytes, why) in [
        (
            written[..written.len() - 1].to_vec(),
            "the index's trailer is",
        ),
        (changed, "the index's trailer is"),
        (
            b"not an index of Git's".to_vec(),
            "does not begin with DIRC",
        ),
    ] {
        fs::write(&index, &bytes).expect("write");
        let invalid = expect_invalid_inputs(&ws.config(body));
        assert!(
            invalid.remedy.contains("its checkout's index was not read")
                && invalid
                    .remedy
                    .contains("or mend what keeps its checkout's index from being read")
                && invalid.remedy.contains(".git/index is refused")
                && invalid.remedy.contains(why),
            "{}",
            invalid.remedy
        );
    }
    fs::write(&index, &written).expect("write");
    ws.passes(body);

    // A `.git` file, as a worktree's top holds, naming no directory, and
    // one naming a directory that is not there.
    let git = ws.path().join(".git");
    let kept = ws.path().join("kept");
    fs::create_dir(&kept).expect("mkdir");
    fs::write(kept.join("index"), &written).expect("write");
    fs::remove_dir_all(&git).expect("rm");
    for (file, why) in [
        ("ref: refs/heads/main\n", ".git is refused"),
        ("gitdir: gone\n", "gone cannot be read"),
    ] {
        fs::write(&git, file).expect("write");
        let invalid = expect_invalid_inputs(&ws.config(body));
        assert!(invalid.remedy.contains(why), "{}", invalid.remedy);
    }
    // One naming it, relative to the checkout's top, and absolute: its
    // index is read there.
    fs::write(&git, "gitdir: kept\n").expect("write");
    ws.passes(body);
    fs::write(&git, format!("gitdir: {}\n", kept.display())).expect("write");
    ws.passes(body);

    // One naming a Git directory another owns -- the root directory, the
    // system's, where the test runs as a user of its own, as the case
    // needs: not taken, as Git takes no repository of another's.
    let (top, system) = (ws.path().metadata(), Path::new("/").metadata());
    let (top, system) = (top.expect("the top").uid(), system.expect("/").uid());
    assert_ne!(
        top, system,
        "the case needs a test that is not the system's"
    );
    fs::write(&git, "gitdir: /\n").expect("write");
    let invalid = expect_invalid_inputs(&ws.config(body));
    assert!(
        invalid.remedy.contains(&format!(
            "/ belongs to user {system}, not to user {top}, who reads it: as Git takes no \
             repository of another's, it is not taken"
        )),
        "{}",
        invalid.remedy
    );
}

/// Verifies: REQ-BUILD-811, REQ-PERM-33. Technique: partition. Oracle: specification.
///
/// A checkout whose top and `.git` are the reading user's, read by that
/// user and by another -- as a directory another owns, and the `.git` they
/// laid in it, are read by a person whose project lies below: taken by the
/// first alone, as Git takes no repository of another's; the other finds
/// nothing recorded, and says whose the top is.
#[test]
fn a_checkout_s_git_is_taken_only_where_it_is_the_reading_user_s() {
    use atomos_config::inputs::{Recorded, Tracking, Untracked};

    let ws = Workspace::new("another-s-git");
    checked_out_under_077(&ws);
    let top = fs::canonicalize(ws.path()).expect("the checkout's place");
    let own = top.metadata().expect("the top").uid();
    let another = own.wrapping_add(1);
    assert!(matches!(
        Recorded::held_to(own).file(&top.join("motd")),
        Tracking::File { executable: false }
    ));
    match Recorded::held_to(another).file(&top.join("motd")) {
        Tracking::Untracked(Untracked::Unread(why)) => assert_eq!(
            atomos_error::said(why.as_ref()),
            format!(
                "{} belongs to user {own}, not to user {another}, who reads it: as Git takes no \
                 repository of another's, it is not taken",
                top.display()
            )
        ),
        other => panic!("{other:?}"),
    }
}

/// Verifies: REQ-PERM-301. Technique: partition. Oracle: specification.
///
/// A submodule's top within a checkout: each source is looked up in the
/// index of the nearest checkout above it.
#[test]
fn a_source_is_judged_by_the_checkout_it_lies_in() {
    let ws = Workspace::new("nested-checkouts");
    // The outer checkout records `vendor` as a submodule's commit, and
    // nothing below it; the submodule's own index records `theme.css`.
    fs::create_dir_all(ws.path().join("vendor")).expect("mkdir");
    fs::create_dir_all(ws.path().join("modules/vendor")).expect("mkdir");
    atomos_testkit::git_index::recorded(ws.path(), &[("vendor", 0o160_000)]);
    let submodule = ws.path().join("modules/vendor");
    atomos_testkit::git_index::recorded(&submodule, &[("theme.css", git_index::FILE)]);
    fs::write(
        ws.path().join("vendor/.git"),
        "gitdir: ../modules/vendor/.git\n",
    )
    .expect("write");
    chmod(&ws.write("vendor/theme.css", "body {}\n"), 0o600);
    chmod(&ws.path().join("vendor"), 0o700);

    ws.passes("files:\n  - from: ./vendor/theme.css\n    to: /srv/theme.css\n");
    // The submodule's top, `0700` on disk: a directory its own index
    // records a file below.
    ws.passes(
        "files:\n  - from: ./vendor\n    to: /srv/vendor\n    recursive: true\n    dot_files: \
         false\n",
    );
    chmod(&ws.write("vendor/notes", "mine\n"), 0o600);
    let invalid =
        expect_invalid_inputs(&ws.config("files:\n  - from: ./vendor/notes\n    to: /srv/notes\n"));
    assert!(
        invalid
            .found
            .ends_with("vendor/notes is a file at 0600 on disk"),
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
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test gives the file it just wrote a private mode"
    )]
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
                     exports/expected.csv\n        to: /srv/import/expected.csv\n        \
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
                "exports/expected.csv"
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
/// [`Workspace::program`] writes.
const PROGRAM: &str = "the supplier's program\n";

impl Workspace {
    /// The supplier's program, at `vendor/program`, and its SHA-256.
    fn program(&self) -> String {
        fs::create_dir_all(self.path().join("vendor")).expect("a directory");
        self.write("vendor/program", PROGRAM);
        sha256(PROGRAM.as_bytes())
    }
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
    let ws = Workspace::new("documents-taken");
    let digest = ws.program();
    ws.write("vendor/bound.cdx.json", &supplier_bill(Some(&digest)));
    ws.write("vendor/unbound.cdx.json", &supplier_bill(None));
    ws.write(
        "vendor/by-digest.openvex.json",
        &supplier_statements(&format!(
            r#"{{"@id": "program", "hashes": {{"sha-256": "{digest}"}}}}"#
        )),
    );
    ws.write(
        "vendor/of-a-component.openvex.json",
        &supplier_statements(r#"{"@id": "pkg:cargo/a@1.0"}"#),
    );
    // Of a part of the copy no bill declares: about the copy all the same.
    ws.write(
        "vendor/of-a-part.openvex.json",
        &supplier_statements(&format!(
            r#"{{"@id": "program", "hashes": {{"sha-256": "{digest}"}},
                "subcomponents": [{{"@id": "pkg:cargo/undeclared@1.0"}}]}}"#
        )),
    );
    ws.passes(&attached(&[
        "./vendor/bound.cdx.json",
        "vendor/unbound.cdx.json",
        "./vendor/by-digest.openvex.json",
        "./vendor/of-a-component.openvex.json",
        "./vendor/of-a-part.openvex.json",
    ]));
}

#[test]
fn a_supplier_s_document_about_other_bytes_is_refused_naming_both() {
    // Requirement: a document naming another digest than its subject's is
    // refused at its line, both named (decision 0281, R3). Technique: the
    // refused cell of R1's table, a document of the release before.
    // Oracle: R3 as written; the digests by `sha256sum`'s rule.
    let ws = Workspace::new("documents-other-bytes");
    let digest = ws.program();
    let before = sha256(b"the release before\n");
    ws.write("vendor/program.cdx.json", &supplier_bill(Some(&before)));
    let config = ws.config(&attached(&["./vendor/program.cdx.json"]));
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
    let ws = Workspace::new("documents-link");
    let digest = ws.program();
    std::os::unix::fs::symlink("program", ws.path().join("vendor/current")).expect("a link");
    ws.write("vendor/bound.cdx.json", &supplier_bill(Some(&digest)));
    ws.write("vendor/unbound-1.cdx.json", &supplier_bill(None));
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
    ws.passes(&copy("./vendor/unbound.cdx.json"));
    let invalid = expect_invalid_inputs(&ws.config(&copy("./vendor/bound.cdx.json")));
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
    let ws = Workspace::new("documents-unreadable-copy");
    ws.program();
    ws.write("vendor/unbound.cdx.json", &supplier_bill(None));
    let program = ws.path().join("vendor/program");
    chmod(&program, 0o000);
    let invalid = expect_invalid_inputs(&ws.config(&format!(
        "{}    mode: \"0755\"\n",
        attached(&["./vendor/unbound.cdx.json"])
    )));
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
    let ws = Workspace::new("documents-tree");
    fs::create_dir_all(ws.path().join("site/js")).expect("a tree");
    ws.write("site/index.html", "<h1>shop</h1>\n");
    ws.write("site/js/app.js", "start();\n");
    std::os::unix::fs::symlink("app.js", ws.path().join("site/js/latest.js")).expect("a link");
    ws.write(
        "site.cdx.json",
        &supplier_bill(Some(&sha256(b"start();\n"))),
    );
    ws.write(
        "other.cdx.json",
        &supplier_bill(Some(&sha256(b"stop();\n"))),
    );
    let tree = |document: &str| {
        format!(
            "files:\n  - from: ./site\n    to: /srv/site\n    recursive: true\n    \
             dot_files: false\n    security_documents:\n      - {document}\n"
        )
    };
    ws.passes(&tree("./site.cdx.json"));
    let config = ws.config(&tree("./other.cdx.json"));
    let invalid = expect_invalid_inputs(&config);
    assert!(
        invalid.expected.contains("one of the 2 files copied"),
        "{}",
        invalid.expected
    );
}

/// Verifies: REQ-RESOURCE-84. Technique: fault-injection -- a document
/// that is a link to a file outside the project, one in a directory
/// linked outside, and one in a directory linked by an absolute path back
/// into the project. Oracle: D-20261224-1424-2 -- a document is read
/// through its links, so where they lead is where it is.
#[test]
fn a_supplier_s_document_whose_links_lead_out_of_the_project_is_refused() {
    let ws = Workspace::new("documents-out");
    let elsewhere = Workspace::new("documents-out-elsewhere");
    let digest = ws.program();
    let outside = elsewhere.write("bill.cdx.json", &supplier_bill(Some(&digest)));
    std::os::unix::fs::symlink(&outside, ws.path().join("vendor/bill.cdx.json")).expect("a link");
    std::os::unix::fs::symlink(elsewhere.path(), ws.path().join("shared")).expect("a link");
    // One that names an absolute path back into the project is refused as
    // well: where it leads depends on the computer (REQ-RESOURCE-84, the
    // rule every reader of a project's file holds).
    ws.write("vendor/own.cdx.json", &supplier_bill(Some(&digest)));
    std::os::unix::fs::symlink(ws.path().join("vendor"), ws.path().join("inward")).expect("a link");
    for document in [
        "./vendor/bill.cdx.json",
        "shared/bill.cdx.json",
        "inward/own.cdx.json",
    ] {
        let invalid = expect_invalid_inputs(&ws.config(&attached(&[document])));
        assert_eq!(invalid.field, "files.security_documents", "{document}");
        assert_eq!(
            invalid.problem, "a document whose links lead out of the project",
            "{document}"
        );
        assert!(
            invalid.remedy.contains("it belongs in the vault"),
            "{}",
            invalid.remedy
        );
    }
}

#[test]
fn a_supplier_s_document_of_no_format_read_is_refused_naming_those_read() {
    // Requirement: an unknown format is refused at its line, the accepted
    // ones named (brief securityattach); what is no file, or more than a
    // document is read to, is not read at all. Technique: partitions --
    // SPDX's JSON, text, a file that is not there, a directory; boundary
    // -- one byte more than the most read, a file whose bytes are never
    // there. Oracle: the rule as written.
    let ws = Workspace::new("documents-unknown");
    ws.program();
    ws.write("vendor/program.spdx.json", r#"{"spdxVersion": "SPDX-2.3"}"#);
    ws.write("vendor/readme.txt", "a program\n");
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
        let config = ws.config(&attached(&[document]));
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
        let invalid = expect_invalid_inputs(&ws.config(&attached(&[document])));
        assert!(invalid.found.ends_with(&why), "{}", invalid.found);
    }
    let config = ws.config(&attached(&["./vendor/program.spdx.json"]));
    let invalid = expect_invalid_inputs(&config);
    assert!(
        invalid
            .expected
            .starts_with("CycloneDX JSON 1.4 to 1.7, OpenVEX 0.2.0, or SARIF 2.1.0"),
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
    let ws = Workspace::new("documents-no-subject");
    ws.program();
    ws.write(
        "vendor/unnamed.cdx.json",
        r#"{"bomFormat": "CycloneDX", "specVersion": "1.6",
            "components": [{"type": "library", "name": "a"}]}"#,
    );
    ws.write(
        "vendor/elsewhere.openvex.json",
        &supplier_statements(r#"{"@id": "pkg:cargo/unrelated@9.9"}"#),
    );
    let config = ws.config(&attached(&["./vendor/unnamed.cdx.json"]));
    let invalid = expect_invalid_inputs(&config);
    assert!(
        invalid.found.contains("names no subject"),
        "{}",
        invalid.found
    );
    let config = ws.config(&attached(&["./vendor/elsewhere.openvex.json"]));
    let invalid = expect_invalid_inputs(&config);
    assert_eq!(
        invalid.problem,
        "statements that name no subject of the copy's"
    );
    assert_eq!(invalid.location.line, 5);
}

/// A project of one machine whose workload `shop` runs the image pinned by
/// `digest`, `sha256:<hex>`, with `documents`, written in
/// `ws` as the project's file.
fn workload_project(ws: &Workspace, digest: &str, documents: &[&str]) -> PathBuf {
    let listed: String = documents
        .iter()
        .flat_map(|document| ["\n      - ", document])
        .collect();
    ws.write(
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
    let ws = Workspace::new("workload-documents");
    let digest = sha256(b"the image's manifest\n");
    let pinned = format!("sha256:{digest}");
    fs::create_dir_all(ws.path().join("vendor")).expect("a directory");
    ws.write("vendor/bound.cdx.json", &supplier_bill(Some(&digest)));
    ws.write("vendor/unbound.cdx.json", &supplier_bill(None));
    let before = sha256(b"the version before\n");
    ws.write("vendor/before.cdx.json", &supplier_bill(Some(&before)));
    ws.write(
        "vendor/of-it.openvex.json",
        &supplier_statements(&format!(
            r#"{{"@id": "shop", "hashes": {{"sha-256": "{digest}"}}}}"#
        )),
    );
    ws.write(
        "vendor/elsewhere.openvex.json",
        &supplier_statements(r#"{"@id": "pkg:cargo/unrelated@9.9"}"#),
    );
    ws.write("vendor/notes.txt", "not a document");
    let taken = workload_project(
        &ws,
        &pinned,
        &[
            "./vendor/bound.cdx.json",
            "vendor/unbound.cdx.json",
            "./vendor/of-it.openvex.json",
        ],
    );
    workload_checked(&taken).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

    let other = workload_refused(&workload_project(
        &ws,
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
        &ws,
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
        &ws,
        &pinned,
        &["./vendor/missing.cdx.json"],
    ));
    assert_eq!(unread.problem, "the document cannot be read");
    assert_eq!(
        unread.remedy,
        "paths are relative to the project's file, as a workload's `dashboards` are"
    );
    let unknown = workload_refused(&workload_project(&ws, &pinned, &["./vendor/notes.txt"]));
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
    let ws = Workspace::new("workload-documents-tagged");
    let digest = sha256(b"the image's manifest\n");
    fs::create_dir_all(ws.path().join("vendor")).expect("a directory");
    ws.write("vendor/bound.cdx.json", &supplier_bill(Some(&digest)));
    ws.write("vendor/unbound.cdx.json", &supplier_bill(None));
    let tagged = |document: &str| {
        let file = workload_project(&ws, &format!("sha256:{digest}"), &[document]);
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
    let ws = Workspace::new("workload-documents-twice");
    let file = workload_project(
        &ws,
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

#[test]
fn every_source_the_build_reads_is_listed_with_how_it_is_read_and_who_names_it() {
    // Decision 0375, research project-store.md §6.2 -- requirement: a
    // version holds exactly what the build reads, taken from the one place
    // that resolves every input. Technique: equivalence partitions over a
    // source's kind -- one file, a tree without and with its dot files, a
    // test's file the machine names and one its project names, the file a
    // test's request carries, a file of a step among a test's steps (M3.152)
    // beside a step that lays none. Oracle: the configuration's own fields
    // (`files.from`, `recursive`, `dot_files`, `tests.files.from`,
    // `tests.body`, `tests.steps.files.from`), the file whose directory each
    // is relative to, and the claim of the check that lays it
    // (`tests:<name>/<number>` for a step).
    let ws = Workspace::new("read-by-the-build");
    let project = ws.write(
        "atomos.project.yaml",
        "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: \
         lan\n    vlan: 10\n    range: 192.168.10.0/24\ntests:\n  - name: shared\n    on: gw\n    \
         command: [/bin/true]\n    files:\n      - from: tests/shared.csv\n        to: \
         /srv/shared.csv\n",
    );
    let machine_s = "files:\n  - from: motd\n    to: /etc/motd\n  - from: site\n    to: \
                     /srv/site\n    recursive: true\n    dot_files: false\n  - from: dots\n    \
                     to: /srv/dots\n    recursive: true\n    dot_files: true\ntests:\n  - name: \
                     own\n    command: [/bin/true]\n    files:\n      - from: own.csv\n        \
                     to: /srv/own.csv\n  - name: sent\n    http: \
                     http://sensor.example.org/readings\n    method: PUT\n    body: \
                     tests/reading.json\n    status: 201\n    from: lan\n  - name: stepped\n    \
                     steps:\n      - command: [/bin/true]\n        files:\n          - from: \
                     step.csv\n            to: /srv/step.csv\n      - command: \
                     [/bin/true]\nnetworks:\n  - \
                     network: uplink\n  - network: lan\n    role: provider\ndns:\n  upstream: \
                     [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n";
    let machine = ws.write("gw.atomos.yaml", machine_s);
    let config =
        atomos_config::recommended::on(&fs::read_to_string(&project).expect("read"), machine_s)
            .expect("assembled");
    let listed: Vec<(PathBuf, String, Option<bool>)> =
        inputs::read_by_the_build(&config, &machine, Some(&project))
            .map(|input| {
                (
                    input.named_in().to_owned(),
                    input.from().to_owned(),
                    input.walked(),
                )
            })
            .collect();
    assert_eq!(
        listed,
        [
            (machine.clone(), "motd".to_owned(), None),
            (machine.clone(), "site".to_owned(), Some(false)),
            (machine.clone(), "dots".to_owned(), Some(true)),
            (machine.clone(), "own.csv".to_owned(), None),
            (machine.clone(), "tests/reading.json".to_owned(), None),
            (machine.clone(), "step.csv".to_owned(), None),
            (project.clone(), "tests/shared.csv".to_owned(), None),
        ]
    );
    // What `check` looks at is the same list: with every source there but
    // the request's file, which `atomos test` reads where it tests the
    // machine (Q-146), it passes.
    for (path, text) in [
        ("motd", "hi\n"),
        ("site/index.html", "<p>\n"),
        ("dots/.hidden", "x\n"),
        ("own.csv", "a\n"),
        ("step.csv", "c\n"),
        ("tests/shared.csv", "b\n"),
    ] {
        let place = ws.path().join(path);
        fs::create_dir_all(place.parent().expect("a directory")).expect("made");
        ws.write(path, text);
    }
    inputs::check(&config, &machine, Some(&project)).expect("every source the build reads");
    // A test's files are the laid ones alone, each by the claim of the check
    // that lays it: no copy, nor the request's body.
    assert_eq!(
        inputs::test_sources(&config, &machine, Some(&project))
            .iter()
            .map(|source| (source.claim.as_str(), source.from.as_str()))
            .collect::<Vec<_>>(),
        [
            ("tests:own", "own.csv"),
            ("tests:stepped/1", "step.csv"),
            ("tests:shared", "tests/shared.csv")
        ]
    );
}

#[test]
fn every_file_the_check_reads_beside_the_sources_is_listed_and_followed() {
    // Decision 0375 as amended 2026-12-30 -- requirement: a version holds
    // every file the check reads of a project, so that a version taken of a
    // project that validates validates too. Technique: equivalence
    // partitions over what names such a file -- a copy's security document
    // (decision 0281), a service's dashboard (decision 0278 section 7), a
    // step's request's file (M3.152), a workload's dashboard and its image's
    // security document in the project's file -- beside a copy, which is
    // taken as it is. Oracle: the fields that name each
    // (`files.security_documents`, `services.dashboards`,
    // `tests.steps.body`, `workloads.dashboards`,
    // `workloads.security_documents`), the file whose directory each is
    // relative to, and a link at a document or a dashboard read through, as
    // the check reads them.
    let ws = Workspace::new("read-for-the-check");
    let project_s = "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  - \
                     name: lan\n    vlan: 10\n    range: 192.168.10.0/24\n";
    let project = ws.write("atomos.project.yaml", project_s);
    let machine_s = "files:\n  - from: vendor/program\n    to: /usr/local/bin/program\n    \
                     security_documents:\n      - vendor/program.vex.json\nservices:\n  - \
                     name: one\n    command: [/usr/bin/one]\n    dashboards:\n      - \
                     dashboards/one.json\ntests:\n  - name: stepped\n    steps:\n      - http: \
                     http://sensor.example.org/readings\n        method: PUT\n        body: \
                     tests/reading.json\n        status: 201\n        from: lan\nnetworks:\n  \
                     - network: uplink\n  - network: lan\n    role: provider\ndns:\n  upstream: \
                     [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n";
    let machine = ws.write("gw.atomos.yaml", machine_s);
    let config = atomos_config::recommended::on(project_s, machine_s)
        .unwrap_or_else(|error| panic!("assembled: {}", atomos_error::said(&error)));
    let listed: Vec<(PathBuf, String, Option<bool>, bool)> =
        inputs::read_by_the_build(&config, &machine, Some(&project))
            .map(|input| {
                (
                    input.named_in().to_owned(),
                    input.from().to_owned(),
                    input.walked(),
                    input.followed(),
                )
            })
            .collect();
    assert_eq!(
        listed,
        [
            (machine.clone(), "vendor/program".to_owned(), None, false),
            (
                machine.clone(),
                "vendor/program.vex.json".to_owned(),
                None,
                true
            ),
            (
                machine.clone(),
                "dashboards/one.json".to_owned(),
                None,
                true
            ),
            (
                machine.clone(),
                "tests/reading.json".to_owned(),
                None,
                false
            ),
        ]
    );
    let workloads = atomos_config::project::read(
        atomos_config::project::FILE,
        &format!(
            "name: home\n{project_s}machines:\n  - name: gw\n    instances: one\nworkloads:\n  - name: \
             shop\n    image: registry.example.org/shop@sha256:{}\n    memory: 64MiB\n    \
             dashboards:\n      - dashboards/shop.json\n    security_documents:\n      - \
             vendor/shop.vex.json\n",
            "0".repeat(64)
        ),
    )
    .unwrap_or_else(|error| panic!("read: {}", atomos_error::said(&error)));
    let of_the_project: Vec<(PathBuf, String, bool)> =
        inputs::read_for_the_project(&workloads, &project)
            .map(|input| {
                (
                    input.named_in().to_owned(),
                    input.from().to_owned(),
                    input.followed(),
                )
            })
            .collect();
    assert_eq!(
        of_the_project,
        [
            (project.clone(), "dashboards/shop.json".to_owned(), true),
            (project.clone(), "vendor/shop.vex.json".to_owned(), true),
        ]
    );
}
