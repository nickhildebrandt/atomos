// SPDX-License-Identifier: Apache-2.0

//! Copying what the operator shipped.
//!
//! The properties are the ones a person would check by hand after a build: the
//! bytes are the bytes, the mode is what was asked for or what the source had,
//! the owner is somebody the image knows about, and a tree arrived whole.

mod base;

use std::fs;
use std::path::PathBuf;

use atomos_config::parse;
use atomos_engine::plan::{self};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::Build;
use atomos_modulekit::rootfs::{Content, Owner};
use atomos_modulekit::{Generated, Rootfs, Sources};

/// A directory beside a configuration, with the files it ships.
struct Shipped(PathBuf);

impl Shipped {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "atomos-files-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create the directory");
        Self(dir)
    }

    fn file(&self, path: &str, contents: &[u8], mode: u32) -> &Self {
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

    /// Build a configuration that ships these files, and say what went wrong.
    fn try_build(&self, source: &str) -> Result<Rootfs, run::Error> {
        let config = parse("gw.yaml", source).expect("the fixture parses");
        let registry = atomos_modules::registry().expect("it registers");
        let sources = Sources::new(&self.0);
        let aux = plan::gather(&config, &registry, &sources, &Generated::unknown())
            .unwrap_or_else(|e| panic!("{e}"));
        let plan = plan::derive(&config, &registry, &aux).expect("a plan");

        let mut image = base::image();
        run::run(
            &plan,
            &registry,
            &mut image,
            &sources,
            &base::Nothing,
            &Cache::none(),
        )
        .map(|_| image)
    }

    /// Build a configuration that ships these files.
    fn build(&self, source: &str) -> Rootfs {
        let config = parse("gw.yaml", source).expect("the fixture parses");
        let registry = atomos_modules::registry().expect("it registers");
        let sources = Sources::new(&self.0);
        let aux = plan::gather(&config, &registry, &sources, &Generated::unknown())
            .unwrap_or_else(|e| panic!("{e}"));
        let plan = plan::derive(&config, &registry, &aux).expect("a plan");

        let mut image = base::image();
        run::run(
            &plan,
            &registry,
            &mut image,
            &sources,
            &base::Nothing,
            &Cache::none(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        image
    }
}

impl Drop for Shipped {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy(what: &str) -> String {
    format!("name: gw\nfiles:\n{what}")
}

// --- one file ----------------------------------------------------------

#[test]
fn a_copied_file_holds_what_its_source_held() {
    let shipped = Shipped::new("contents");
    shipped.file("motd", b"welcome to gw\n", 0o644);

    let image = shipped.build(&copy("  - from: motd\n    to: /etc/motd\n"));
    assert_eq!(
        image.read("/etc/motd").expect("the copy"),
        b"welcome to gw\n",
        "byte for byte, with no header: these are the operator's bytes"
    );
}

#[test]
fn a_file_that_is_not_text_survives_being_copied() {
    // A certificate, a key, an image. A module that treated a copy as text
    // would corrupt every one of them.
    let shipped = Shipped::new("binary");
    let bytes: Vec<u8> = (0..=255u8).collect();
    shipped.file("blob", &bytes, 0o600);

    let image = shipped.build(&copy("  - from: blob\n    to: /usr/share/blob\n"));
    assert_eq!(image.read("/usr/share/blob").expect("the copy"), bytes);
}

#[test]
fn a_copy_keeps_its_sources_mode_when_none_was_declared() {
    // What a filesystem does. A default here would be atomos deciding
    // something the operator already decided.
    let shipped = Shipped::new("mode-kept");
    shipped.file("hook", b"#!/bin/sh\n", 0o755);

    let image = shipped.build(&copy("  - from: hook\n    to: /usr/local/bin/hook\n"));
    assert_eq!(
        image.entry("/usr/local/bin/hook").expect("the copy").mode,
        0o755
    );
}

#[test]
fn a_declared_mode_is_the_mode_the_copy_has() {
    let shipped = Shipped::new("mode-declared");
    shipped.file("secret", b"token\n", 0o644);

    let image = shipped.build(&copy(
        "  - from: secret\n    to: /etc/secret\n    mode: \"0600\"\n",
    ));
    assert_eq!(image.entry("/etc/secret").expect("the copy").mode, 0o600);
}

#[test]
fn a_copy_belongs_to_root_unless_it_was_given_to_somebody() {
    let shipped = Shipped::new("owner-default");
    shipped.file("motd", b"hello\n", 0o644);

    let image = shipped.build(&copy("  - from: motd\n    to: /etc/motd\n"));
    assert_eq!(
        image.entry("/etc/motd").expect("the copy").owner,
        Owner::ROOT
    );
}

#[test]
fn an_owner_is_resolved_against_the_image_rather_than_the_build_machine() {
    // `_apt` is 42 in a Debian image and something else entirely on whatever
    // machine somebody happens to be building from. The configuration cannot
    // name it -- coherence refuses an owner no `users` block declares -- but
    // the module's own interface can, and that is the face other modules use
    // (§5b).
    use atomos_modulekit::{Module as _, Need, Step};

    let shipped = Shipped::new("owner-image");
    shipped.file("thing", b"x\n", 0o644);

    let step = Step::new(
        "files",
        "copy thing to /var/lib/thing",
        atomos_modulekit::Limit::minutes(1),
    )
    .with("from", "thing")
    .with("to", "/var/lib/thing")
    .with("owner", "_apt")
    .with("group", "nogroup")
    .with("mode", "from the source")
    .with("recursive", "false")
    .reading(Need::file("thing"));

    let mut image = base::image();
    atomos_modules::files::Files
        .run(
            &step,
            &mut Build {
                image: &mut image,
                sources: &Sources::new(&shipped.0),
                sandbox: &base::Nothing,
                written: &atomos_modulekit::Written::default(),
                images: &atomos_modulekit::images::NoImages,
                builds: &atomos_modulekit::builds::NoBuilds,
            },
        )
        .unwrap_or_else(|error| panic!("{error}"));

    assert_eq!(
        image.entry("/var/lib/thing").expect("the copy").owner,
        Owner::user(42, 65534)
    );
}

#[test]
fn a_numeric_owner_is_taken_as_it_is() {
    // An id nothing in the image has a name for is still an id: a service
    // account created later by a package has a number now.
    let shipped = Shipped::new("owner-numeric");
    shipped.file("thing", b"x\n", 0o644);

    let image = shipped.build(&copy(
        "  - from: thing\n    to: /var/lib/thing\n    owner: \"1500\"\n    group: \"1500\"\n",
    ));
    assert_eq!(
        image.entry("/var/lib/thing").expect("the copy").owner,
        Owner::user(1500, 1500)
    );
}

#[test]
fn a_copy_can_belong_to_an_account_the_configuration_declared() {
    // Which is why the module runs after the one that creates them: an owner
    // that does not exist yet is a copy owned by nobody.
    let shipped = Shipped::new("owner-declared");
    shipped.file("thing", b"x\n", 0o644);

    let image = shipped.build(
        "name: gw\nusers:\n  - name: ada\nfiles:\n  - from: thing\n    \
         to: /srv/thing\n    owner: ada\n    group: ada\n",
    );
    assert_eq!(
        image.entry("/srv/thing").expect("the copy").owner,
        Owner::user(36_398, 36_398)
    );
}

#[test]
fn a_copy_into_an_accounts_ssh_directory_leaves_it_the_accounts_and_closed() {
    // The keys step writes ~/.ssh and the copy writes inside it, so the keys
    // come first: a copy first would make ~/.ssh on its way, as root's and
    // open, and that is what the keys step would have found (Q-106).
    let shipped = Shipped::new("into-ssh");
    shipped.file("ssh_config", b"Host *\n", 0o600);
    let source = "\
name: gw
networks:
  - name: private
    role: provider
    vlan: 30
    address: 192.168.10.1/24
  - name: wan
    role: consumer
    address: dhcp
    public: true
dns:
  upstream: [9.9.9.9, 149.112.112.112]
users:
  - name: ada
ssh:
  reachable_from: [private]
  users:
    - name: ada
      keys:
        - \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs ada\"
files:
  - from: ssh_config
    to: /home/ada/.ssh/config
    owner: ada
    group: ada
";

    let config = parse("gw.yaml", source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let sources = Sources::new(&shipped.0);
    let aux = plan::gather(&config, &registry, &sources, &Generated::unknown())
        .unwrap_or_else(|e| panic!("{e}"));
    let plan = plan::derive(&config, &registry, &aux).expect("a plan");
    let at = |summary: &str| {
        plan.steps
            .iter()
            .position(|planned| planned.step.summary.starts_with(summary))
            .unwrap_or_else(|| panic!("no step {summary:?}"))
    };
    assert!(
        at("Authorize SSH keys for ada") < at("Copy file"),
        "the directory before what is in it"
    );

    let image = shipped.build(source);
    let ssh = image.entry("/home/ada/.ssh").expect("the directory");
    assert_eq!((ssh.mode, ssh.owner), (0o700, Owner::user(36_398, 36_398)));
    assert!(image.exists("/home/ada/.ssh/config"));
    assert!(image.exists("/home/ada/.ssh/authorized_keys"));
}

// --- a whole tree ------------------------------------------------------

#[test]
fn a_tree_named_through_a_link_is_copied_from_where_the_link_leads() {
    // `site` is a link to the directory a release lives in. The tree below it
    // was always walked there; its top used to be copied as the link, which
    // put the tree's files below a link in the image.
    use std::os::unix::fs::PermissionsExt as _;

    let shipped = Shipped::new("tree-through-a-link");
    shipped.file("releases/42/index.html", b"<h1>", 0o644);
    fs::set_permissions(
        shipped.0.join("releases/42"),
        fs::Permissions::from_mode(0o750),
    )
    .expect("a mode of its own");
    shipped.link("site", "releases/42");

    let image = shipped.build(&copy(
        "  - from: site\n    to: /srv/www\n    recursive: true\n    dot_files: false\n",
    ));

    let root = image.entry("/srv/www").expect("the tree's top");
    assert_eq!(root.content, Content::Directory, "a directory, not a link");
    assert_eq!(
        root.mode, 0o750,
        "with the mode of the directory it leads to"
    );
    assert_eq!(image.read("/srv/www/index.html").expect("a file"), b"<h1>");
}

#[test]
fn a_recursive_copy_brings_the_tree_with_its_shape() {
    let shipped = Shipped::new("tree");
    shipped.file("site/index.html", b"<h1>", 0o644);
    shipped.file("site/assets/style.css", b"body{}", 0o644);
    shipped.link("site/current.html", "index.html");

    let image = shipped.build(&copy(
        "  - from: site\n    to: /srv/www\n    recursive: true\n    dot_files: false\n",
    ));

    assert_eq!(image.read("/srv/www/index.html").expect("a file"), b"<h1>");
    assert_eq!(
        image.read("/srv/www/assets/style.css").expect("a file"),
        b"body{}"
    );
    assert_eq!(
        image.entry("/srv/www/assets").expect("a directory").content,
        Content::Directory
    );
    assert_eq!(
        image
            .entry("/srv/www/current.html")
            .expect("a link")
            .content,
        Content::Symlink("index.html".to_owned()),
        "a link is copied as a link: following one would pull in whatever it points at"
    );
}

#[test]
fn the_dot_file_answer_decides_what_comes_along() {
    let shipped = Shipped::new("dots");
    shipped.file("site/index.html", b"page", 0o644);
    shipped.file("site/.htaccess", b"rules", 0o644);

    let without = shipped.build(&copy(
        "  - from: site\n    to: /srv/www\n    recursive: true\n    dot_files: false\n",
    ));
    assert!(!without.exists("/srv/www/.htaccess"));

    let with = shipped.build(&copy(
        "  - from: site\n    to: /srv/www\n    recursive: true\n    dot_files: true\n",
    ));
    assert_eq!(with.read("/srv/www/.htaccess").expect("a file"), b"rules");
}

#[test]
fn a_tree_belongs_to_whoever_it_was_given_to() {
    let shipped = Shipped::new("tree-owner");
    shipped.file("site/index.html", b"page", 0o644);

    let image = shipped.build(&copy(
        "  - from: site\n    to: /srv/www\n    recursive: true\n    dot_files: false\n    \
         owner: \"33\"\n    group: \"33\"\n",
    ));
    for path in ["/srv/www", "/srv/www/index.html"] {
        assert_eq!(
            image.entry(path).expect("in the image").owner,
            Owner::user(33, 33),
            "{path}"
        );
    }
}

// --- what is refused ---------------------------------------------------

#[test]
fn an_owner_the_image_does_not_have_is_refused_rather_than_guessed_at() {
    // The configuration's own route is closed by coherence, which is where
    // this belongs. What is checked here is the other side of the same rule:
    // a module calling the interface directly gets the same answer rather than
    // a copy owned by nobody.
    use atomos_modulekit::{Module as _, Need, Step};

    let shipped = Shipped::new("owner-missing");
    shipped.file("thing", b"x\n", 0o644);

    let step = Step::new(
        "files",
        "copy thing to /srv/thing",
        atomos_modulekit::Limit::minutes(1),
    )
    .with("from", "thing")
    .with("to", "/srv/thing")
    .with("owner", "nobody-here")
    .with("group", "root")
    .with("mode", "from the source")
    .with("recursive", "false")
    .reading(Need::file("thing"));

    let mut image = base::image();
    let Err(error) = atomos_modules::files::Files.run(
        &step,
        &mut Build {
            image: &mut image,
            sources: &Sources::new(&shipped.0),
            sandbox: &base::Nothing,
            written: &atomos_modulekit::Written::default(),
            images: &atomos_modulekit::images::NoImages,
            builds: &atomos_modulekit::builds::NoBuilds,
        },
    ) else {
        panic!("an owner the image has never heard of is not an owner");
    };
    assert!(error.to_string().contains("nobody-here"), "{error}");
    assert!(error.to_string().contains("belong to nobody"), "{error}");
}

#[test]
fn an_owner_a_package_creates_names_the_package_when_it_did_not_come() {
    use atomos_modulekit::{Module as _, Need, Step};

    let shipped = Shipped::new("owner-packaged");
    shipped.file("thing", b"x\n", 0o644);
    let step = Step::new(
        "files",
        "copy thing to /srv/thing",
        atomos_modulekit::Limit::minutes(1),
    )
    .with("from", "thing")
    .with("to", "/srv/thing")
    .with("owner", "postgres")
    .with("group", "root")
    .with("mode", "from the source")
    .with("recursive", "false")
    .reading(Need::file("thing"));

    let mut image = base::image();
    let Err(error) = atomos_modules::files::Files.run(
        &step,
        &mut Build {
            image: &mut image,
            sources: &Sources::new(&shipped.0),
            sandbox: &base::Nothing,
            written: &atomos_modulekit::Written::default(),
            images: &atomos_modulekit::images::NoImages,
            builds: &atomos_modulekit::builds::NoBuilds,
        },
    ) else {
        panic!("postgres is not in an image nothing installed PostgreSQL into");
    };
    assert!(
        error
            .to_string()
            .contains("`postgresql-common` creates it when it is installed"),
        "{error}"
    );
}

#[test]
fn a_source_that_moved_since_the_check_says_which_one() {
    let shipped = Shipped::new("moved");
    shipped.file("motd", b"hello\n", 0o644);

    let config =
        parse("gw.yaml", &copy("  - from: motd\n    to: /etc/motd\n")).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let sources = Sources::new(&shipped.0);
    let aux = plan::gather(&config, &registry, &sources, &Generated::unknown())
        .expect("it is there when gathered");
    let plan = plan::derive(&config, &registry, &aux).expect("a plan");

    fs::remove_file(shipped.0.join("motd")).expect("take it away again");
    let mut image = base::image();
    let Err(error) = run::run(
        &plan,
        &registry,
        &mut image,
        &sources,
        &base::Nothing,
        &Cache::none(),
    ) else {
        panic!("a source that is gone cannot be copied");
    };
    assert!(error.to_string().contains("motd"), "{error}");
}

#[test]
fn a_copy_onto_a_file_a_module_writes_stops_the_build() {
    // One file, one writer (§11c). A copy onto a path a module generates would
    // otherwise be won by whichever step ran last -- silently. The check step
    // knows the common paths; this is the build catching all the others.
    let shipped = Shipped::new("onto-a-module");
    shipped.file("target", b"vm\n", 0o644);
    let Err(error) =
        shipped.try_build("name: gw\nfiles:\n  - from: ./target\n    to: /etc/atomos/target\n")
    else {
        panic!("two writers for one file is not a build");
    };
    let said = atomos_modulekit::said(&error);
    assert!(said.contains("/etc/atomos/target"), "{said}");
    assert!(
        said.contains("files") && said.contains("identity"),
        "both writers named: {said}"
    );
}

/// A copy step over `to`, the way the planner makes one, saying or not saying
/// that it replaces what atomos writes there.
fn a_copy_over(to: &str, replaces: bool) -> atomos_modulekit::Step {
    let step = atomos_modulekit::Step::new(
        "files",
        format!("copy thing to {to}"),
        atomos_modulekit::Limit::minutes(1),
    )
    .with("from", "thing")
    .with("to", to)
    .with("owner", "root")
    .with("group", "root")
    .with("mode", "from the source")
    .with("recursive", "false")
    .reading(atomos_modulekit::Need::file("thing"));
    if replaces {
        step.with("replaces atomos", "true").taking_over(to)
    } else {
        step
    }
}

/// Run one copy step on an image in which the apt module wrote `written`.
fn copied_over(written: &str, step: &atomos_modulekit::Step) -> Result<Rootfs, String> {
    use atomos_modulekit::Module as _;

    let shipped = Shipped::new("replaces");
    shipped.file("thing", b"ours\n", 0o644);
    let mut record = atomos_modulekit::Written::default();
    record.wrote("apt", &[written.trim_start_matches('/').to_owned()].into());
    let mut image = base::image();
    atomos_modules::files::Files
        .run(
            step,
            &mut Build {
                image: &mut image,
                sources: &Sources::new(&shipped.0),
                sandbox: &base::Nothing,
                written: &record,
                images: &atomos_modulekit::images::NoImages,
                builds: &atomos_modulekit::builds::NoBuilds,
            },
        )
        .map(|()| image)
        .map_err(|error| atomos_modulekit::said(&error))
}

#[test]
fn a_copy_replaces_a_file_atomos_writes_only_where_the_configuration_says_so() {
    // Q-099: one file, one writer, and a copy is no exception unless the
    // configuration says so where it names the file -- never on a command line.
    let sources_list = "/etc/apt/sources.list";
    let image = copied_over(sources_list, &a_copy_over(sources_list, true))
        .unwrap_or_else(|said| panic!("{said}"));
    assert_eq!(image.read(sources_list), Some(&b"ours\n"[..]));

    // Without saying so: refused, naming the module and the field.
    let said = copied_over(sources_list, &a_copy_over(sources_list, false))
        .expect_err("not without saying so");
    assert!(said.contains("the apt module writes"), "{said}");
    assert!(said.contains("`replaces_atomos: true`"), "{said}");

    // Saying so where atomos writes nothing: a field claiming what is not so.
    let said =
        copied_over(sources_list, &a_copy_over("/etc/motd", true)).expect_err("nothing to replace");
    assert!(
        said.contains("nothing atomos writes is at /etc/motd"),
        "{said}"
    );
}
