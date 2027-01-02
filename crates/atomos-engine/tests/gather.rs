// SPDX-License-Identifier: Apache-2.0

//! Reading what the steps say they read.
//!
//! The planner is pure and the cache key is not allowed to be: a step that
//! copies a file has to cache on the file's *contents*, or editing the file
//! leaves the build serving what the last one produced. This is the part that
//! reads, and the properties are about what changes a digest and what does
//! not.

mod common;

use std::fs;

use atomos_config::schema::Config;
use atomos_engine::plan;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error as ModuleError, Legacy, Module};
use atomos_modulekit::registry::Registry;
use atomos_modulekit::sources::{Need, Sources};
use atomos_modulekit::step::Step;
use tempfile::TempDir;

use common::modules::Reads;

/// Put a file in a directory, making the directories above it.
fn put(directory: &TempDir, path: &str, contents: &str) {
    let target = directory.path().join(path);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).expect("create the directories");
    }
    fs::write(target, contents).expect("write the file");
}

/// Put a symbolic link in a directory, where one may have been.
fn link(directory: &TempDir, path: &str, target: &str) {
    let at = directory.path().join(path);
    let _ = fs::remove_file(&at);
    std::os::unix::fs::symlink(target, at).expect("make the link");
}

/// What `registry`'s modules' steps for `config` read, gathered from
/// `sources`: every module asked once, against nothing generated.
fn gathered_of(
    config: &Config,
    registry: &Registry,
    sources: &Sources,
) -> Result<plan::Auxiliary, plan::Error> {
    common::answers(config, registry, &Generated::unknown())?.gather(registry, sources, None)
}

/// The digest gathered for one need, from one directory.
fn gathered(directory: &TempDir, need: Need) -> [u8; 32] {
    let (name, need_again) = (need.name.clone(), need.clone());
    let gathered = gathered_of(
        &common::config(""),
        &common::registry(vec![Box::new(Reads(vec![need]))], &[]),
        &Sources::new(directory.path()),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    gathered
        .digest(&need_again)
        .unwrap_or_else(|| panic!("{name} was not gathered"))
}

#[test]
fn what_a_file_contains_decides_its_digest() {
    let workspace = common::directory("contents");
    put(&workspace, "motd", "welcome\n");
    let before = gathered(&workspace, Need::file("motd"));

    put(&workspace, "motd", "go away\n");
    assert_ne!(
        before,
        gathered(&workspace, Need::file("motd")),
        "editing the file must not leave the build serving the old contents"
    );
}

#[test]
fn a_file_that_did_not_change_has_the_digest_it_had() {
    // The other half, and the one the cache exists for: a build that changed
    // nothing must not redo the work.
    let workspace = common::directory("stable");
    put(&workspace, "motd", "welcome\n");
    assert_eq!(
        gathered(&workspace, Need::file("motd")),
        gathered(&workspace, Need::file("motd"))
    );
}

#[test]
fn a_file_in_a_tree_changes_the_trees_digest() {
    let workspace = common::directory("tree");
    put(&workspace, "site/index.html", "page");
    put(&workspace, "site/assets/style.css", "css");
    let before = gathered(&workspace, Need::tree("site", false));

    put(&workspace, "site/assets/style.css", "different css");
    assert_ne!(before, gathered(&workspace, Need::tree("site", false)));
}

#[test]
fn the_umask_a_project_was_checked_out_under_changes_no_digest() {
    // A copy takes Git's mode -- the executable bit Git records, or of a
    // file it does not the owner's, and nothing else of a file's, nothing of
    // a directory's -- so the rest of a mode is no input: a checkout under
    // umask 002, 022 or 077 builds the same steps.
    use std::os::unix::fs::PermissionsExt as _;
    let workspace = common::directory("umask");
    put(&workspace, "motd", "hello\n");
    put(&workspace, "site/index.html", "page");
    let chmod = |path: &str, mode| {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test sets modes on the project files it wrote"
        )]
        fs::set_permissions(
            workspace.path().join(path),
            fs::Permissions::from_mode(mode),
        )
        .expect("chmod");
    };
    chmod("motd", 0o644);
    chmod("site", 0o755);
    chmod("site/index.html", 0o644);
    let file = gathered(&workspace, Need::file("motd"));
    let tree = gathered(&workspace, Need::tree("site", false));

    for (file_mode, directory_mode) in [(0o664, 0o775), (0o600, 0o700), (0o654, 0o750)] {
        chmod("motd", file_mode);
        chmod("site", directory_mode);
        chmod("site/index.html", file_mode);
        assert_eq!(
            file,
            gathered(&workspace, Need::file("motd")),
            "{file_mode:04o}"
        );
        assert_eq!(
            tree,
            gathered(&workspace, Need::tree("site", false)),
            "{directory_mode:04o}"
        );
    }
}

#[test]
fn a_files_executable_bit_is_part_of_its_digest_alone_and_in_a_tree() {
    // A copy that does not say `mode` is 0755 where the source's owner may
    // execute it, so `chmod +x` on the source is a different image even with
    // the same bytes in it.
    use std::os::unix::fs::PermissionsExt as _;
    let workspace = common::directory("file-mode");
    put(&workspace, "hook", "#!/bin/sh\n");
    put(&workspace, "site/hook", "#!/bin/sh\n");
    let chmod = |path: &str, mode| {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test sets modes on the project files it wrote"
        )]
        fs::set_permissions(
            workspace.path().join(path),
            fs::Permissions::from_mode(mode),
        )
        .expect("chmod");
    };
    chmod("hook", 0o644);
    chmod("site/hook", 0o644);
    let file = gathered(&workspace, Need::file("hook"));
    let tree = gathered(&workspace, Need::tree("site", false));

    chmod("hook", 0o744);
    chmod("site/hook", 0o744);
    assert_ne!(file, gathered(&workspace, Need::file("hook")));
    assert_ne!(tree, gathered(&workspace, Need::tree("site", false)));
}

#[test]
fn a_file_added_to_a_tree_changes_its_digest_even_when_nothing_else_did() {
    let workspace = common::directory("added");
    put(&workspace, "site/index.html", "page");
    let before = gathered(&workspace, Need::tree("site", false));

    put(&workspace, "site/about.html", "page");
    assert_ne!(before, gathered(&workspace, Need::tree("site", false)));
}

#[test]
fn the_dot_file_answer_is_part_of_what_a_tree_is() {
    // The same directory with and without dot files is not the same input,
    // and a build that cached across the two would produce the other one.
    let workspace = common::directory("dots");
    put(&workspace, "site/index.html", "page");
    put(&workspace, "site/.htaccess", "rules");

    assert_ne!(
        gathered(&workspace, Need::tree("site", false)),
        gathered(&workspace, Need::tree("site", true))
    );
}

#[test]
fn a_registry_that_reads_nothing_gathers_nothing() {
    // The ordinary case, and worth an assertion of its own: gathering is what
    // costs a build a filesystem, and a configuration whose steps read nothing
    // should not touch one at all.
    let workspace = common::directory("nothing");
    let gathered = gathered_of(
        &common::config(""),
        &Registry::new(Vec::new(), |_| {
            atomos_modulekit::registry::Derived::new([1; 32], false)
        })
        .expect("no modules is a registry"),
        &Sources::new(workspace.path()),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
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
    let workspace = common::directory("once");
    put(&workspace, "motd", "welcome\n");

    let registry = Registry::new(vec![Box::new(Reads(vec![Need::file("motd")]))], |_| {
        atomos_modulekit::registry::Derived::new([1; 32], false)
    })
    .expect("one module");

    let gathered = gathered_of(
        &common::config(""),
        &registry,
        &Sources::new(workspace.path()),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(gathered.len(), 1);
}

#[test]
fn a_file_that_is_not_there_is_named_rather_than_guessed_at() {
    // The check step resolves every path a configuration names, so this is
    // almost always a file that moved between the check and the build.
    let workspace = common::directory("missing");
    let Err(error) = gathered_of(
        &common::config(""),
        &common::registry(vec![Box::new(Reads(vec![Need::file("./motd")]))], &[]),
        &Sources::new(workspace.path()),
    ) else {
        panic!("there is no such file");
    };
    assert!(
        error.to_string().contains("./motd"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("a step reads"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn where_a_link_in_a_tree_points_is_part_of_what_the_tree_is() {
    // A link is copied as a link, so what it points at is what the image gets
    // -- and repointing it changes the copy without changing a single file.
    let workspace = common::directory("links");
    put(&workspace, "site/index.html", "page");
    put(&workspace, "site/other.html", "page");
    link(&workspace, "site/current.html", "index.html");
    let before = gathered(&workspace, Need::tree("site", false));

    link(&workspace, "site/current.html", "other.html");
    assert_ne!(before, gathered(&workspace, Need::tree("site", false)));
}

/// A second module, for a second step that reads the same source.
struct AlsoReads(Need);

impl Module for AlsoReads {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("also-reads")
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for AlsoReads {
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, ModuleError> {
        Ok(vec![
            Step::new(
                atomos_modulekit::module::ModuleId::new("also-reads"),
                "place it again, differently",
                atomos_modulekit::limit::Limit::minutes(1),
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
    let workspace = common::directory("dot-files-twice");
    put(&workspace, "site/index.html", "<p>hello</p>\n");
    put(&workspace, "site/.htaccess", "Deny from all\n");
    let (with, without) = (Need::tree("site", true), Need::tree("site", false));
    let registry = Registry::new(
        vec![
            Box::new(Reads(vec![with.clone()])),
            Box::new(AlsoReads(without.clone())),
        ],
        |_| atomos_modulekit::registry::Derived::new([1; 32], false),
    )
    .expect("two");
    let gathered = || {
        gathered_of(
            &common::config(""),
            &registry,
            &Sources::new(workspace.path()),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };

    let before = gathered();
    put(&workspace, "site/.htaccess", "Allow from all\n");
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
