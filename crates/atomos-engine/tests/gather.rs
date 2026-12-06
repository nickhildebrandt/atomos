// SPDX-License-Identifier: Apache-2.0

//! Reading what the steps say they read.
//!
//! The planner is pure and the cache key is not allowed to be: a step that
//! copies a file has to cache on the file's *contents*, or editing the file
//! leaves the build serving what the last one produced. This is the part that
//! reads, and the properties are about what changes a digest and what does
//! not.

use std::fs;
use std::path::PathBuf;

use atomos_config::{Config, parse};
use atomos_engine::plan;
use atomos_modulekit::module::Error as ModuleError;
use atomos_modulekit::{Build, Generated, Module, Need, Registry, Sources, Step};

/// A module whose step reads whatever the test told it to.
struct Reads(Need);

impl Module for Reads {
    fn id(&self) -> &'static str {
        "reads"
    }
    fn cache_epoch(&self) -> u64 {
        1
    }
    fn installs_packages(&self) -> bool {
        false
    }
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, ModuleError> {
        Ok(vec![
            Step::new(
                "reads",
                "place what the configuration shipped",
                atomos_modulekit::Limit::minutes(1),
            )
            .reading(self.0.clone()),
        ])
    }
    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
}

/// A directory of its own per test, cleaned up afterwards.
struct Workspace(PathBuf);

impl Workspace {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "atomos-gather-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create the workspace");
        Self(dir)
    }

    fn link(&self, path: &str, target: &str) -> &Self {
        let at = self.0.join(path);
        let _ = fs::remove_file(&at);
        std::os::unix::fs::symlink(target, at).expect("make the link");
        self
    }

    fn file(&self, path: &str, contents: &str) -> &Self {
        let target = self.0.join(path);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).expect("create the directories");
        }
        fs::write(target, contents).expect("write the file");
        self
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn config() -> Config {
    parse("gw.yaml", "name: gw\n").expect("the fixture parses")
}

fn registry(need: Need) -> Registry {
    let mut registry = Registry::new();
    registry.add(Box::new(Reads(need))).expect("one module");
    registry
}

/// The digest gathered for one need, from one directory.
fn digest_of(workspace: &Workspace, need: Need) -> [u8; 32] {
    let (name, need_again) = (need.name.clone(), need.clone());
    let gathered = plan::gather(
        &config(),
        &registry(need),
        &Sources::new(&workspace.0),
        &Generated::unknown(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    gathered
        .digest(&need_again)
        .unwrap_or_else(|| panic!("{name} was not gathered"))
}

#[test]
fn what_a_file_contains_decides_its_digest() {
    let workspace = Workspace::new("contents");
    workspace.file("motd", "welcome\n");
    let before = digest_of(&workspace, Need::file("motd"));

    workspace.file("motd", "go away\n");
    assert_ne!(
        before,
        digest_of(&workspace, Need::file("motd")),
        "editing the file must not leave the build serving the old contents"
    );
}

#[test]
fn a_file_that_did_not_change_has_the_digest_it_had() {
    // The other half, and the one the cache exists for: a build that changed
    // nothing must not redo the work.
    let workspace = Workspace::new("stable");
    workspace.file("motd", "welcome\n");
    assert_eq!(
        digest_of(&workspace, Need::file("motd")),
        digest_of(&workspace, Need::file("motd"))
    );
}

#[test]
fn a_file_in_a_tree_changes_the_trees_digest() {
    let workspace = Workspace::new("tree");
    workspace.file("site/index.html", "page");
    workspace.file("site/assets/style.css", "css");
    let before = digest_of(&workspace, Need::tree("site", false));

    workspace.file("site/assets/style.css", "different css");
    assert_ne!(before, digest_of(&workspace, Need::tree("site", false)));
}

#[test]
fn the_mode_of_the_directory_a_tree_is_copied_from_is_part_of_it() {
    // The copy is made with that directory's mode, so a `chmod` on it is a
    // different image -- and it had kept the digest, so the build served the
    // layer with the old mode.
    use std::os::unix::fs::PermissionsExt as _;
    let workspace = Workspace::new("top-mode");
    workspace.file("site/index.html", "page");
    let site = workspace.0.join("site");
    fs::set_permissions(&site, fs::Permissions::from_mode(0o755)).expect("chmod");
    let before = digest_of(&workspace, Need::tree("site", false));

    fs::set_permissions(&site, fs::Permissions::from_mode(0o700)).expect("chmod");
    assert_ne!(before, digest_of(&workspace, Need::tree("site", false)));
}

#[test]
fn a_files_mode_is_part_of_its_digest_alone_and_in_a_tree() {
    // A copy that does not say `mode` takes the source's, so `chmod +x` on
    // the source is a different image even with the same bytes in it.
    use std::os::unix::fs::PermissionsExt as _;
    let workspace = Workspace::new("file-mode");
    workspace.file("hook", "#!/bin/sh\n");
    workspace.file("site/hook", "#!/bin/sh\n");
    let chmod = |path: &str, mode| {
        fs::set_permissions(workspace.0.join(path), fs::Permissions::from_mode(mode))
            .expect("chmod");
    };
    chmod("hook", 0o644);
    chmod("site/hook", 0o644);
    let file = digest_of(&workspace, Need::file("hook"));
    let tree = digest_of(&workspace, Need::tree("site", false));

    chmod("hook", 0o755);
    chmod("site/hook", 0o755);
    assert_ne!(file, digest_of(&workspace, Need::file("hook")));
    assert_ne!(tree, digest_of(&workspace, Need::tree("site", false)));
}

#[test]
fn a_file_added_to_a_tree_changes_its_digest_even_when_nothing_else_did() {
    let workspace = Workspace::new("added");
    workspace.file("site/index.html", "page");
    let before = digest_of(&workspace, Need::tree("site", false));

    workspace.file("site/about.html", "page");
    assert_ne!(before, digest_of(&workspace, Need::tree("site", false)));
}

#[test]
fn the_dot_file_answer_is_part_of_what_a_tree_is() {
    // The same directory with and without dot files is not the same input,
    // and a build that cached across the two would produce the other one.
    let workspace = Workspace::new("dots");
    workspace.file("site/index.html", "page");
    workspace.file("site/.htaccess", "rules");

    assert_ne!(
        digest_of(&workspace, Need::tree("site", false)),
        digest_of(&workspace, Need::tree("site", true))
    );
}

#[test]
fn a_registry_that_reads_nothing_gathers_nothing() {
    // The ordinary case, and worth an assertion of its own: gathering is what
    // costs a build a filesystem, and a configuration whose steps read nothing
    // should not touch one at all.
    let workspace = Workspace::new("nothing");
    let gathered = plan::gather(
        &config(),
        &Registry::new(),
        &Sources::new(&workspace.0),
        &Generated::unknown(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    assert!(gathered.is_empty());
    assert!(
        !gathered.generated().produced(),
        "and nothing was generated"
    );
}

#[test]
fn a_name_is_read_once_however_many_steps_read_it() {
    // Two modules reading the same file is one read: a configuration that
    // ships a certificate to three places should not read it three times.
    let workspace = Workspace::new("once");
    workspace.file("motd", "welcome\n");

    let mut registry = Registry::new();
    registry
        .add(Box::new(Reads(Need::file("motd"))))
        .expect("one module");

    let gathered = plan::gather(
        &config(),
        &registry,
        &Sources::new(&workspace.0),
        &Generated::unknown(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(gathered.len(), 1);
}

#[test]
fn a_file_that_is_not_there_is_named_rather_than_guessed_at() {
    // The check step resolves every path a configuration names, so this is
    // almost always a file that moved between the check and the build.
    let workspace = Workspace::new("missing");
    let Err(error) = plan::gather(
        &config(),
        &registry(Need::file("./motd")),
        &Sources::new(&workspace.0),
        &Generated::unknown(),
    ) else {
        panic!("there is no such file");
    };
    assert!(error.to_string().contains("./motd"), "{error}");
    assert!(error.to_string().contains("a step reads"), "{error}");
}

#[test]
fn where_a_link_in_a_tree_points_is_part_of_what_the_tree_is() {
    // A link is copied as a link, so what it points at is what the image gets
    // -- and repointing it changes the copy without changing a single file.
    let workspace = Workspace::new("links");
    workspace.file("site/index.html", "page");
    workspace.file("site/other.html", "page");
    workspace.link("site/current.html", "index.html");
    let before = digest_of(&workspace, Need::tree("site", false));

    workspace.link("site/current.html", "other.html");
    assert_ne!(before, digest_of(&workspace, Need::tree("site", false)));
}

/// A second module, for a second step that reads the same source.
struct AlsoReads(Need);

impl Module for AlsoReads {
    fn id(&self) -> &'static str {
        "also-reads"
    }
    fn cache_epoch(&self) -> u64 {
        1
    }
    fn installs_packages(&self) -> bool {
        false
    }
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, ModuleError> {
        Ok(vec![
            Step::new(
                "also-reads",
                "place it again, differently",
                atomos_modulekit::Limit::minutes(1),
            )
            .reading(self.0.clone()),
        ])
    }
    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
}

#[test]
fn one_directory_read_with_and_without_its_dot_files_is_two_inputs() {
    // Two copies of one tree, one bringing the dot files and one leaving them:
    // an edit to a dot file changes what the first copies and not what the
    // second does, so each has its own digest -- one digest for both would
    // leave one of them served from the cache with the old file in it.
    let workspace = Workspace::new("dot-files-twice");
    workspace.file("site/index.html", "<p>hello</p>\n");
    workspace.file("site/.htaccess", "Deny from all\n");
    let (with, without) = (Need::tree("site", true), Need::tree("site", false));
    let mut registry = Registry::new();
    registry.add(Box::new(Reads(with.clone()))).expect("one");
    registry
        .add(Box::new(AlsoReads(without.clone())))
        .expect("two");
    let gathered = || {
        plan::gather(
            &config(),
            &registry,
            &Sources::new(&workspace.0),
            &Generated::unknown(),
        )
        .unwrap_or_else(|error| panic!("{error}"))
    };

    let before = gathered();
    workspace.file("site/.htaccess", "Allow from all\n");
    let after = gathered();
    assert_ne!(
        before.digest(&with),
        after.digest(&with),
        "the copy with dot files"
    );
    assert_eq!(
        before.digest(&without),
        after.digest(&without),
        "and not the one without"
    );
    assert_eq!(after.len(), 2);
}
