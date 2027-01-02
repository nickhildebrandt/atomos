// SPDX-License-Identifier: Apache-2.0

//! Copying what the operator shipped.
//!
//! The properties are the ones a person would check by hand after a build: the
//! bytes are the bytes, the mode is what was asked for or Git's -- never the
//! umask the project was checked out under --
//! the owner is somebody the image knows about, and a tree arrived whole.

mod common;

use std::fs;

use atomos_config::schema::Config;
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
use atomos_modulekit::sources::{self, Source, Sources};
use atomos_testkit::git_index;

/// A directory beside a configuration, with the files it ships, in a
/// checkout of its own whose index records nothing until the test says
/// what Git records (`git_index::Checkout`).
struct Shipped(git_index::Checkout);

impl Shipped {
    fn new(name: &str) -> Self {
        Self(git_index::Checkout::new(
            std::path::Path::new(env!("CARGO_TARGET_TMPDIR")),
            &format!("atomos-files-{name}-"),
        ))
    }

    fn path(&self) -> &std::path::Path {
        self.0.path()
    }

    fn file(&self, path: &str, contents: &[u8], mode: u32) -> &Self {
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

    /// Build `gw`'s file `source`, which ships these files, and say what
    /// went wrong.
    fn try_build(&self, source: &str) -> Result<Rootfs, run::Error> {
        self.try_build_config(&common::alone(source))
    }

    /// Build `config`, which ships these files, and say what went wrong.
    fn try_build_config(&self, config: &Config) -> Result<Rootfs, run::Error> {
        self.try_build_config_on(config, common::image())
    }

    /// [`Shipped::try_build_config`], onto `image` as it is given.
    fn try_build_config_on(
        &self,
        config: &Config,
        mut image: Rootfs,
    ) -> Result<Rootfs, run::Error> {
        let registry = atomos_modules::registry().expect("it registers");
        let sources = Sources::new(self.path());
        let asked = common::answers(config, &registry, &Generated::unknown())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let aux = asked
            .gather(&registry, &sources, None)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let plan = asked.derive(&registry, &aux).expect("a plan");

        run::run(
            &plan,
            &registry,
            &mut image,
            &sources,
            &common::sandboxes::Nothing,
            &Cache::none(),
        )
        .map(|_| image)
    }

    /// Build `gw`'s file `source`, which ships these files.
    fn build(&self, source: &str) -> Rootfs {
        self.build_config(&common::alone(source))
    }

    /// Build `config`, which ships these files.
    fn build_config(&self, config: &Config) -> Rootfs {
        self.try_build_config(config)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }
}

fn copy(what: &str) -> String {
    format!("files:\n{what}")
}

// --- one file ----------------------------------------------------------

#[test]
fn a_copied_file_holds_what_its_source_held() {
    let shipped = Shipped::new("contents");
    shipped.file("motd", b"welcome to gw\n", 0o644);

    let image = shipped.build(&copy(
        "  - from: motd\n    to: /etc/motd\n    replaces_atomos: true\n",
    ));
    assert_eq!(
        image.read("/etc/motd").expect("the copy"),
        b"welcome to gw\n",
        "byte for byte, with no header: these are the operator's bytes"
    );
}

/// Requirement: roadmap M18.55 and Q-099, the greeting of a login is the
/// identity module's, and a project's own replaces it only where the copy
/// says so. Technique: the same copy with the field and without. Oracle:
/// the build's refusal of two writers of one file, naming the module that
/// writes it, and the project's bytes where it may.
#[test]
fn a_greeting_of_the_project_s_own_replaces_atomos_s_only_where_it_says_so() {
    let shipped = Shipped::new("greeting");
    shipped.file("motd", b"The office's gateway.\n", 0o644);

    let Err(refused) = shipped.try_build("files:\n  - from: motd\n    to: /etc/motd\n") else {
        panic!("a copy over the greeting without saying so");
    };
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("identity writes /etc/motd") && said.contains("One file has one writer"),
        "{said}"
    );
    let image =
        shipped.build("files:\n  - from: motd\n    to: /etc/motd\n    replaces_atomos: true\n");
    assert_eq!(
        image.read("/etc/motd"),
        Some(&b"The office's gateway.\n"[..])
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
fn a_copy_without_a_declared_mode_has_gits_whatever_the_checkout_made_it() {
    // The umask of whoever checked the project out made these modes; an
    // image that carried them would differ by who built it (§13). What a
    // copy takes of a source Git does not record -- none is, here -- is the
    // one bit Git would record, the owner's executable bit, and a privilege
    // bit never comes along unwritten. The 077 sources, untracked, are
    // private on disk, which the input check refuses before any build
    // (`atomos-config`'s tests/inputs.rs); here is the module's rule alone.
    let shipped = Shipped::new("mode-of-git");
    let cases = [
        ("motd-002", 0o664, 0o644),
        ("motd-022", 0o644, 0o644),
        ("motd-077", 0o600, 0o644),
        ("hook-002", 0o775, 0o755),
        ("hook-077", 0o700, 0o755),
        ("hook-setuid", 0o4755, 0o755),
    ];
    for (name, on_disk, _) in cases {
        shipped.file(name, b"#!/bin/sh\n", on_disk);
    }
    let copies = cases
        .iter()
        .map(|(name, _, _)| format!("  - from: {name}\n    to: /usr/local/bin/{name}\n"))
        .collect::<Vec<_>>()
        .concat();

    let image = shipped.build(&copy(&copies));
    for (name, on_disk, in_image) in cases {
        assert_eq!(
            image
                .entry(&format!("/usr/local/bin/{name}"))
                .expect("the copy")
                .mode,
            in_image,
            "{name}, checked out at {on_disk:04o}"
        );
    }
}

/// The copies of a person's project, none with a mode: a file, a script
/// and a tree of pages.
const PROJECT_COPIES: &str = "  - from: motd\n    to: /usr/share/project/motd\n  - from: hook\n    \
                              to: /usr/local/bin/hook\n  - from: site\n    to: /srv/site\n    \
                              recursive: true\n    dot_files: false\n";

/// Each path [`PROJECT_COPIES`] writes, with its mode in `image`.
fn project_modes(image: &Rootfs) -> Vec<(&'static str, u32)> {
    [
        "/usr/share/project/motd",
        "/usr/local/bin/hook",
        "/srv/site",
        "/srv/site/index.html",
    ]
    .into_iter()
    .map(|path| (path, image.entry(path).expect("the copy").mode))
    .collect()
}

/// Each claim `files:mode` of `source`'s copies whose mode the source
/// gives it (`mode-from-source`), asked as the claim says: the mode
/// `sources::file_mode` gives what `shipped`'s sources read of it -- and
/// whether it holds of `image`.
fn modes_from_source_hold(shipped: &Shipped, source: &str, image: &Rootfs) -> Vec<(String, bool)> {
    use atomos_config::expectations::Check;

    let sources = Sources::new(shipped.path());
    atomos_config::expectations::derive(&common::alone(source))
        .into_iter()
        .filter_map(|claim| match claim.check {
            Check::FileModeFromSource { path, source } => {
                let Ok(Source::File { executable, .. }) = sources.read(&source) else {
                    panic!("{source} is a file of the project");
                };
                let holds = image.entry(&path).map(|entry| entry.mode)
                    == Some(sources::file_mode(executable));
                Some((path, holds))
            }
            _ => None,
        })
        .collect()
}

/// Verifies: REQ-PERM-31, REQ-PERM-301. Technique: metamorphic. Oracle: relation.
///
/// One project checked out under umask 022, 027 and a person's 077, with
/// its index (roadmap M2.42): the image's modes are the same, 0644, 0755
/// and 0755, whatever the disk's, and the claims `files:mode` hold of each.
#[test]
fn a_person_s_checkout_under_077_gives_the_image_what_one_under_022_does() {
    let built = |umask: u32| {
        let shipped = Shipped::new(&format!("checkout-{umask:03o}"));
        shipped
            .file("motd", b"welcome\n", 0o666 & !umask)
            .file("hook", b"#!/bin/sh\n", 0o777 & !umask)
            .file("site/index.html", b"page\n", 0o666 & !umask);
        {
            use std::os::unix::fs::PermissionsExt as _;
            #[expect(
                clippy::disallowed_methods,
                reason = "made here: the fixture's directory gets the mode the umask would give it"
            )]
            fs::set_permissions(
                shipped.path().join("site"),
                fs::Permissions::from_mode(0o777 & !umask),
            )
            .expect("the tree's mode");
        }
        git_index::recorded(
            shipped.path(),
            &[
                ("hook", git_index::EXECUTABLE),
                ("motd", git_index::FILE),
                ("site/index.html", git_index::FILE),
            ],
        );
        let image = shipped.build(&copy(PROJECT_COPIES));
        let claims = modes_from_source_hold(&shipped, &copy(PROJECT_COPIES), &image);
        (project_modes(&image), claims)
    };
    let (under_022, claims_022) = built(0o022);
    assert_eq!(
        under_022,
        [
            ("/usr/share/project/motd", 0o644),
            ("/usr/local/bin/hook", 0o755),
            ("/srv/site", 0o755),
            ("/srv/site/index.html", 0o644),
        ]
    );
    assert_eq!(
        claims_022,
        [
            ("/usr/share/project/motd".to_owned(), true),
            ("/usr/local/bin/hook".to_owned(), true),
        ]
    );
    for umask in [0o027, 0o077] {
        let (under, claims) = built(umask);
        assert_eq!(under, under_022, "umask {umask:03o}");
        assert_eq!(claims, claims_022, "umask {umask:03o}");
    }
}

/// Verifies: REQ-PERM-31. Technique: partition. Oracle: specification.
///
/// The executable bit Git records against the disk's, each way (roadmap
/// M2.42): the copy's mode is the index's, whatever the disk says, and the
/// claim `files:mode` agrees with the copy.
#[test]
fn a_copy_takes_the_executable_bit_git_records_not_the_disk_s() {
    let shipped = Shipped::new("bit-of-git");
    shipped
        .file("motd", b"welcome\n", 0o700)
        .file("hook", b"#!/bin/sh\n", 0o600);
    git_index::recorded(
        shipped.path(),
        &[("hook", git_index::EXECUTABLE), ("motd", git_index::FILE)],
    );
    let source = copy(
        "  - from: motd\n    to: /usr/share/project/motd\n  - from: hook\n    to: \
         /usr/local/bin/hook\n",
    );
    let image = shipped.build(&source);
    assert_eq!(
        image
            .entry("/usr/share/project/motd")
            .expect("the copy")
            .mode,
        0o644,
        "recorded 100644, 0700 on disk"
    );
    assert_eq!(
        image.entry("/usr/local/bin/hook").expect("the copy").mode,
        0o755,
        "recorded 100755, 0600 on disk"
    );
    assert_eq!(
        modes_from_source_hold(&shipped, &source, &image),
        [
            ("/usr/share/project/motd".to_owned(), true),
            ("/usr/local/bin/hook".to_owned(), true),
        ]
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

    let image = shipped.build(&copy(
        "  - from: motd\n    to: /etc/motd\n    replaces_atomos: true\n",
    ));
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
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::sources::Need;
    use atomos_modulekit::step::Step;

    let shipped = Shipped::new("owner-image");
    shipped.file("thing", b"x\n", 0o644);

    let step = Step::new(
        atomos_modules::files::ID,
        "copy thing to /var/lib/thing",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("from", "thing")
    .with("to", "/var/lib/thing")
    .with("owner", "_apt")
    .with("group", "nogroup")
    .with("mode", "the source's executable bit")
    .with("recursive", "false")
    .reading(Need::file("thing"));

    let mut image = common::image();
    atomos_modules::files::Files
        .run(
            &step,
            &mut Build {
                image: &mut image,
                sources: &Sources::new(shipped.path()),
                sandbox: &common::sandboxes::Nothing,
                written: &atomos_modulekit::written::Written::default(),
            },
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

    assert_eq!(
        image.entry("/var/lib/thing").expect("the copy").owner,
        Owner::user(42, 65534)
    );
}

#[test]
fn a_copy_can_belong_to_an_account_the_configuration_declared() {
    // Which is why the module runs after the one that creates them: an owner
    // that does not exist yet is a copy owned by nobody.
    let shipped = Shipped::new("owner-declared");
    shipped.file("thing", b"x\n", 0o644);

    let image = shipped.build(
        "users:\n  - name: ada\n    service: false\nfiles:\n  - from: thing\n    \
         to: /srv/thing\n    owner: ada\n    group: ada\n",
    );
    assert_eq!(
        image.entry("/srv/thing").expect("the copy").owner,
        Owner::user(36_398, 36_398)
    );
}

#[test]
fn only_a_copy_that_makes_directories_in_its_owner_s_home_carries_the_home() {
    // The home is part of a copy's step only where the copy makes something
    // in it: the same person's copy elsewhere keeps the key it had.
    let shipped = Shipped::new("home-input");
    shipped.file("ssh_config", b"Host *\n", 0o600);
    let project = "\
domain: home.arpa
networks:
  - name: private
    range: 192.168.10.0/24
    vlan: 30
  - name: wan
    internet: exposed
";
    let source = "\
vault:
  unlock: passphrase
networks:
  - network: private
    role: provider
  - network: wan
dns:
  upstream: [9.9.9.9, 149.112.112.112]
users:
  - name: ada
    service: false
ssh:
  reachable_from: [private]
  users:
    - user: ada
      keys:
        - \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs ada\"
files:
  - from: ssh_config
    to: /home/ada/.ssh/config
    owner: ada
  - from: ssh_config
    to: /etc/ada/deep/config
    owner: ada
";

    let config = common::on(project, source);
    let registry = atomos_modules::registry().expect("it registers");
    let sources = Sources::new(shipped.path());
    let asked = common::answers(&config, &registry, &Generated::unknown())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let aux = asked
        .gather(&registry, &sources, None)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let plan = asked.derive(&registry, &aux).expect("a plan");
    let home_of = |to: &str| {
        plan.steps
            .iter()
            .find(|planned| planned.step.inputs.get("to").map(String::as_str) == Some(to))
            .unwrap_or_else(|| panic!("a step copies to {to}"))
            .step
            .inputs
            .get("home")
            .cloned()
    };
    assert_eq!(
        home_of("/home/ada/.ssh/config").as_deref(),
        Some("/home/ada")
    );
    assert_eq!(home_of("/etc/ada/deep/config"), None);
}

#[test]
fn a_file_where_a_directory_on_the_way_into_a_home_goes_fails_the_build_by_its_name() {
    // The image holds a file at ~/.ssh: the copy into it refuses to turn it
    // into the person's directory, and says which.
    let shipped = Shipped::new("home-in-the-way");
    shipped.file("ssh_config", b"Host *\n", 0o600);
    let project = "\
domain: home.arpa
networks:
  - name: private
    range: 192.168.10.0/24
    vlan: 30
  - name: wan
    internet: exposed
";
    let source = "\
vault:
  unlock: passphrase
networks:
  - network: private
    role: provider
  - network: wan
dns:
  upstream: [9.9.9.9, 149.112.112.112]
users:
  - name: ada
    service: false
ssh:
  reachable_from: [private]
  users:
    - user: ada
      keys:
        - \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs ada\"
files:
  - from: ssh_config
    to: /home/ada/.ssh/config
    owner: ada
  - from: ssh_config
    to: /etc/ada/deep/config
";

    let config = common::on(project, source);
    let mut image = common::image();
    image
        .put("/home/ada/.ssh", Entry::file("in the way\n", 0o644))
        .expect("a file in the way");
    let error = shipped
        .try_build_config_on(&config, image)
        .expect_err("a file is not made a directory");
    let said = atomos_error::said(&error);
    assert!(said.contains("making /home/ada/.ssh"), "{said}");
}

#[test]
fn a_copy_into_an_accounts_ssh_directory_leaves_it_the_accounts_and_closed() {
    // The copy makes ~/.ssh on its way, inside the person's home, so it is
    // the person's and closed -- made by the tree it would be root's and
    // open, and the person could not write in their own ~/.ssh. The keys
    // are not in it: they are root's file for the account.
    let shipped = Shipped::new("into-ssh");
    shipped.file("ssh_config", b"Host *\n", 0o600);
    let project = "\
domain: home.arpa
networks:
  - name: private
    range: 192.168.10.0/24
    vlan: 30
  - name: wan
    internet: exposed
";
    let source = "\
vault:
  unlock: passphrase
networks:
  - network: private
    role: provider
  - network: wan
dns:
  upstream: [9.9.9.9, 149.112.112.112]
users:
  - name: ada
    service: false
ssh:
  reachable_from: [private]
  users:
    - user: ada
      keys:
        - \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs ada\"
files:
  - from: ssh_config
    to: /home/ada/.ssh/config
    owner: ada
  - from: ssh_config
    to: /etc/ada/deep/config
";

    let config = common::on(project, source);
    let image = shipped.build_config(&config);
    // The directory is the account's with its own group, as the home is,
    // whatever group the copy is given: none here, so root's.
    let ada = Owner::user(36_398, 36_398);
    let ssh = image.entry("/home/ada/.ssh").expect("the directory");
    assert_eq!((ssh.mode, ssh.owner), (0o700, ada));
    let copied = image.entry("/home/ada/.ssh/config").expect("the copy");
    assert_eq!((copied.mode, copied.owner), (0o644, Owner::user(36_398, 0)));
    assert!(!image.exists("/home/ada/.ssh/authorized_keys"));
    assert!(image.exists("/etc/atomos/ssh/ada"));
    // Outside an account's directory, the way is root's and open.
    for made in ["/etc/ada", "/etc/ada/deep"] {
        let directory = image.entry(made).expect("made on the way");
        assert_eq!(
            (directory.mode, directory.owner),
            (0o755, Owner::ROOT),
            "{made}"
        );
    }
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
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test gives a mode to the directory its fixture made"
    )]
    fs::set_permissions(
        shipped.path().join("releases/42"),
        fs::Permissions::from_mode(0o750),
    )
    .expect("a mode of the checkout's own");
    shipped.link("site", "releases/42");

    let image = shipped.build(&copy(
        "  - from: site\n    to: /srv/www\n    recursive: true\n    dot_files: false\n",
    ));

    let root = image.entry("/srv/www").expect("the tree's top");
    assert_eq!(root.content, Content::Directory, "a directory, not a link");
    assert_eq!(
        root.mode, 0o755,
        "with the mode every copied directory has, not the one it leads to"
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
fn a_declared_mode_closes_a_tree_s_directories_as_well_as_its_files() {
    // A tree declared private keeps its file names private too: its
    // directories take the declared mode as `chmod X` does, a search bit for
    // each read bit, whatever mode the checkout gave them.
    use std::os::unix::fs::PermissionsExt as _;

    let shipped = Shipped::new("tree-declared");
    shipped.file("keys/host/id", b"material", 0o644);
    for directory in ["keys", "keys/host"] {
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test gives modes to the directories its fixture made"
        )]
        fs::set_permissions(
            shipped.path().join(directory),
            fs::Permissions::from_mode(0o775),
        )
        .expect("a mode of the checkout's own");
    }

    let tree = |mode: &str| {
        shipped.build(&copy(&format!(
            "  - from: keys\n    to: /etc/keys\n    recursive: true\n    \
             dot_files: false\n{mode}"
        )))
    };
    let mode = |image: &Rootfs, path: &str| image.entry(path).expect("in the image").mode;

    let private = tree("    mode: \"0600\"\n");
    assert_eq!(mode(&private, "/etc/keys"), 0o700, "the tree's top");
    assert_eq!(mode(&private, "/etc/keys/host"), 0o700, "a directory in it");
    assert_eq!(mode(&private, "/etc/keys/host/id"), 0o600, "a file in it");

    let shared = tree("    mode: \"0640\"\n");
    assert_eq!(mode(&shared, "/etc/keys/host"), 0o750);
    assert_eq!(mode(&shared, "/etc/keys/host/id"), 0o640);

    let undeclared = tree("");
    assert_eq!(
        mode(&undeclared, "/etc/keys/host"),
        0o755,
        "not the checkout's 0775"
    );
    assert_eq!(mode(&undeclared, "/etc/keys/host/id"), 0o644);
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

    let image = shipped.build(
        "users:\n  - name: ada\n    service: false\nfiles:\n  - from: site\n    to: /srv/www\n    \
         recursive: true\n    dot_files: false\n    owner: ada\n    group: ada\n",
    );
    for path in ["/srv/www", "/srv/www/index.html"] {
        assert_eq!(
            image.entry(path).expect("in the image").owner,
            Owner::user(36_398, 36_398),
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
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::sources::Need;
    use atomos_modulekit::step::Step;

    let shipped = Shipped::new("owner-missing");
    shipped.file("thing", b"x\n", 0o644);

    let step = Step::new(
        atomos_modules::files::ID,
        "copy thing to /srv/thing",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("from", "thing")
    .with("to", "/srv/thing")
    .with("owner", "nobody-here")
    .with("group", "root")
    .with("mode", "the source's executable bit")
    .with("recursive", "false")
    .reading(Need::file("thing"));

    let mut image = common::image();
    let Err(error) = atomos_modules::files::Files.run(
        &step,
        &mut Build {
            image: &mut image,
            sources: &Sources::new(shipped.path()),
            sandbox: &common::sandboxes::Nothing,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("an owner the image has never heard of is not an owner");
    };
    assert!(
        error.to_string().contains("nobody-here"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("belong to nobody"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn an_owner_a_package_creates_names_the_package_when_it_did_not_come() {
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::sources::Need;
    use atomos_modulekit::step::Step;

    let shipped = Shipped::new("owner-packaged");
    shipped.file("thing", b"x\n", 0o644);
    let step = Step::new(
        atomos_modules::files::ID,
        "copy thing to /srv/thing",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("from", "thing")
    .with("to", "/srv/thing")
    .with("owner", "postgres")
    .with("group", "root")
    .with("mode", "the source's executable bit")
    .with("recursive", "false")
    .reading(Need::file("thing"));

    let mut image = common::image();
    let Err(error) = atomos_modules::files::Files.run(
        &step,
        &mut Build {
            image: &mut image,
            sources: &Sources::new(shipped.path()),
            sandbox: &common::sandboxes::Nothing,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("postgres is not in an image nothing installed PostgreSQL into");
    };
    assert!(
        error
            .to_string()
            .contains("`postgresql-common` creates it when it is installed"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_source_that_moved_since_the_check_says_which_one() {
    let shipped = Shipped::new("moved");
    shipped.file("motd", b"hello\n", 0o644);

    let config = common::projects::alone(&copy(
        "  - from: motd\n    to: /etc/motd\n    replaces_atomos: true\n",
    ))
    .expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let sources = Sources::new(shipped.path());
    let asked = common::answers(&config, &registry, &Generated::unknown()).expect("its steps");
    let aux = asked
        .gather(&registry, &sources, None)
        .expect("it is there when gathered");
    let plan = asked.derive(&registry, &aux).expect("a plan");

    fs::remove_file(shipped.path().join("motd")).expect("take it away again");
    let mut image = common::image();
    let Err(error) = run::run(
        &plan,
        &registry,
        &mut image,
        &sources,
        &common::sandboxes::Nothing,
        &Cache::none(),
    ) else {
        panic!("a source that is gone cannot be copied");
    };
    assert!(
        error.to_string().contains("motd"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_copy_onto_a_file_a_module_writes_stops_the_build() {
    // One file, one writer (§11c). A copy onto a path a module generates would
    // otherwise be won by whichever step ran last -- silently. The check step
    // knows the common paths; this is the build catching all the others.
    let shipped = Shipped::new("onto-a-module");
    shipped.file("target", b"vm\n", 0o644);
    let Err(error) = shipped.try_build("files:\n  - from: ./target\n    to: /etc/atomos/target\n")
    else {
        panic!("two writers for one file is not a build");
    };
    let said = atomos_error::said(&error);
    assert!(said.contains("/etc/atomos/target"), "{said}");
    assert!(
        said.contains("files") && said.contains("identity"),
        "both writers named: {said}"
    );
}

/// A copy step over `to`, the way the planner makes one, saying or not saying
/// that it replaces what atomos writes there.
fn a_copy_over(to: &str, replaces: bool) -> atomos_modulekit::step::Step {
    let step = atomos_modulekit::step::Step::new(
        atomos_modules::files::ID,
        format!("copy thing to {to}"),
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("from", "thing")
    .with("to", to)
    .with("owner", "root")
    .with("group", "root")
    .with("mode", "the source's executable bit")
    .with("recursive", "false")
    .reading(atomos_modulekit::sources::Need::file("thing"));
    if replaces { step.taking_over(to) } else { step }
}

/// Run one copy step on an image in which the apt module wrote `written`.
fn copied_over(written: &str, step: &atomos_modulekit::step::Step) -> Result<Rootfs, String> {
    use atomos_modulekit::module::Legacy as _;

    let shipped = Shipped::new("replaces");
    shipped.file("thing", b"ours\n", 0o644);
    let mut record = atomos_modulekit::written::Written::default();
    record.wrote(
        atomos_modules::apt::ID,
        &[written.trim_start_matches('/').to_owned()].into(),
    );
    let mut image = common::image();
    atomos_modules::files::Files
        .run(
            step,
            &mut Build {
                image: &mut image,
                sources: &Sources::new(shipped.path()),
                sandbox: &common::sandboxes::Nothing,
                written: &record,
            },
        )
        .map(|()| image)
        .map_err(|error| atomos_error::said(&error))
}

#[test]
fn a_copy_replaces_a_file_atomos_writes_only_where_the_configuration_says_so() {
    // Q-099: one file, one writer, and a copy is no exception unless the
    // configuration says so where it names the file -- never on a command line.
    let sources_list = "/etc/apt/sources.list";
    let image = copied_over(sources_list, &a_copy_over(sources_list, true))
        .unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(image.read(sources_list), Some(&b"ours\n"[..]));

    // Without saying so: refused, naming the module and the field.
    let why = copied_over(sources_list, &a_copy_over(sources_list, false))
        .expect_err("not without saying so");
    assert!(why.contains("the apt module writes"), "{why}");
    assert!(why.contains("`replaces_atomos: true`"), "{why}");

    // Saying so where atomos writes nothing: a field claiming what is not so.
    let why = copied_over(sources_list, &a_copy_over("/etc/motd.d/office", true))
        .expect_err("nothing to replace");
    assert!(
        why.contains("nothing atomos writes is at /etc/motd.d/office"),
        "{why}"
    );
}

#[test]
fn a_copy_that_says_it_replaces_atomos_takes_the_file_over_in_its_step() {
    // Q-099: the field reaches the step as the path it takes over, which is
    // what the build's one-writer rule lets through and is in the step's key
    // (`Step::canonical`); a copy that does not say so keeps the step it had. Partition: the field set
    // and left out; oracle: the planner's contract above `steps`.
    use atomos_modulekit::module::Legacy as _;
    let step_of = |field: &str| {
        let config = common::alone(&copy(&format!(
            "  - from: ./sources.list\n    to: /etc/apt/sources.list\n{field}"
        )));
        let mut steps = atomos_modules::files::Files
            .steps(&config, &Generated::default())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(steps.len(), 1, "{steps:?}");
        steps.remove(0)
    };
    let replacing = step_of("    replaces_atomos: true\n");
    assert_eq!(replacing.takes_over, ["/etc/apt/sources.list"]);
    let plain = step_of("");
    assert_eq!(plain.takes_over, Vec::<String>::new());
    assert_eq!(replacing.inputs, plain.inputs, "the same inputs");
    assert_ne!(replacing.canonical(), plain.canonical(), "and two keys");
}

/// What the files module answers to `step`, run on `image` with what
/// `shipped` holds beside the configuration.
fn step_answered_on(
    step: &atomos_modulekit::step::Step,
    mut image: Rootfs,
    shipped: &Shipped,
) -> Result<Rootfs, atomos_modulekit::module::Error> {
    use atomos_modulekit::module::Legacy as _;
    atomos_modules::files::Files
        .run(
            step,
            &mut Build {
                image: &mut image,
                sources: &Sources::new(shipped.path()),
                sandbox: &common::sandboxes::Nothing,
                written: &atomos_modulekit::written::Written::default(),
            },
        )
        .map(|()| image)
}

#[test]
fn a_step_without_a_destination_or_a_source_to_read_is_refused_by_what_it_lacks() {
    // The planner gives every copy a destination and the source it reads
    // (`steps` above); a step without one is refused by its name rather than
    // guessed at. Partition: each part left out alone.
    let shipped = Shipped::new("lacking");
    shipped.file("thing", b"x\n", 0o644);
    let whole = a_copy_over("/srv/thing", false);

    let mut no_destination = whole.clone();
    no_destination.inputs.remove("to");
    let refused =
        step_answered_on(&no_destination, common::image(), &shipped).expect_err("no destination");
    assert_eq!(
        refused.to_string(),
        "files: a step with no destination in it, which the planner does not produce"
    );

    let mut nothing_read = whole.clone();
    nothing_read.needs.clear();
    let refused =
        step_answered_on(&nothing_read, common::image(), &shipped).expect_err("nothing to read");
    assert_eq!(
        refused.to_string(),
        "files: a step with no source to read in it, which the planner does not produce"
    );

    let copied = step_answered_on(&whole, common::image(), &shipped).unwrap_or_else(|error| {
        panic!("{}", atomos_error::said(&error));
    });
    assert_eq!(copied.read("/srv/thing"), Some(&b"x\n"[..]));
}

/// A tree copy of `from` to `/srv/tree`, as the planner makes one.
fn a_tree_copy(from: &str) -> atomos_modulekit::step::Step {
    atomos_modulekit::step::Step::new(
        atomos_modules::files::ID,
        format!("copy {from} to /srv/tree"),
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("from", from)
    .with("to", "/srv/tree")
    .with("owner", "root")
    .with("group", "root")
    .with("mode", "the source's executable bit")
    .with("recursive", "true")
    .with("dot files", "false")
    .reading(atomos_modulekit::sources::Need::tree(from, false))
}

#[test]
fn a_tree_that_cannot_be_copied_is_refused_by_what_in_it_cannot_be() {
    // Partition of the tree's source: a file where a directory belongs, and
    // a directory holding a name that is not text; oracle: the sources'
    // contract (`tree_root`, `walk`), the source's name said as the
    // configuration wrote it.
    use std::os::unix::ffi::OsStrExt as _;

    let shipped = Shipped::new("tree-refused");
    shipped.file("plain", b"x\n", 0o644);
    let refused =
        step_answered_on(&a_tree_copy("plain"), common::image(), &shipped).expect_err("a file");
    assert_eq!(refused.to_string(), "files: reading plain");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("a tree is copied from a directory, and this is not one"),
        "{said}"
    );

    shipped.file("site/index.html", b"<h1>", 0o644);
    fs::write(
        shipped
            .path()
            .join("site")
            .join(std::ffi::OsStr::from_bytes(b"caf\xe9")),
        b"latin-1",
    )
    .expect("a name of bytes");
    let refused =
        step_answered_on(&a_tree_copy("site"), common::image(), &shipped).expect_err("not text");
    assert_eq!(refused.to_string(), "files: reading site");
    let said = atomos_error::said(&refused);
    assert!(said.contains("its name is not UTF-8"), "{said}");
}

#[test]
fn a_copy_the_image_cannot_hold_where_it_goes_is_refused_by_its_destination() {
    // The image holds a file at /srv, where the copy's directory belongs:
    // the tree's refusal, said as the copy's destination. Oracle: `place`'s
    // contract, the tree's error under the destination's name.
    let shipped = Shipped::new("blocked");
    shipped.file("thing", b"x\n", 0o644);
    let mut image = common::image();
    image.write("/srv", b"a file\n", 0o644).expect("written");
    let refused =
        step_answered_on(&a_copy_over("/srv/thing", false), image, &shipped).expect_err("blocked");
    assert_eq!(refused.to_string(), "files: writing /srv/thing");
}

#[test]
fn a_group_the_image_does_not_have_is_refused_by_its_name() {
    // The group half of `an_owner_the_image_does_not_have_is_...`: resolved
    // in the image's /etc/group, and refused as a group, not an account.
    let shipped = Shipped::new("group-missing");
    shipped.file("thing", b"x\n", 0o644);
    let mut step = a_copy_over("/srv/thing", false);
    step.inputs
        .insert("group".to_owned(), "no-such-group".to_owned());
    let refused = step_answered_on(&step, common::image(), &shipped).expect_err("no such group");
    assert!(
        refused
            .to_string()
            .starts_with("files: the image has no group called \"no-such-group\""),
        "{}",
        atomos_error::said(&refused)
    );
}
