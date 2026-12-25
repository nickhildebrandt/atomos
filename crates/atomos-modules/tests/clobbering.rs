// SPDX-License-Identifier: Apache-2.0

//! What happens when a package takes a file this project wrote.
//!
//! The defect this exists for was silent: Debian's `tmpfiles` rules replace
//! `/etc/vconsole.conf` with a symbolic link on every package install, and a
//! keymap written into it disappeared without a word. Every test here agreed
//! with the module, because they all look at the tree before the next `apt`
//! run (§12).

mod common;

use std::collections::BTreeMap;

use atomos_modulekit::build::Build;
use atomos_modulekit::rootfs::{Entry, Rootfs};
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
use atomos_modulekit::written::Written;
use atomos_modules::apt::{self, Request};

/// A sandbox that writes over one path, the way a maintainer script would.
struct Overwriting {
    path: &'static str,
    with: Entry,
}

impl Sandbox for Overwriting {
    fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
        Some(&common::sandboxes::Chooses)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn run(&self, image: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
        let mut entries = image.entries().clone();
        entries.insert(self.path.to_owned(), self.with.clone());
        image
            .undergo(&[], entries.into_iter().collect())
            .expect("a tree the image can hold");
        Ok(())
    }
}

/// Install one package into an image where `path` holds `ours`, with a
/// sandbox that replaces it, and `written` saying who is guarding what.
fn install_over(
    written: &Written,
    path: &'static str,
    ours: &str,
    theirs: Entry,
) -> Result<(), String> {
    installed_after(written, path, ours, theirs, Step::Earlier)
}

/// Where the file of ours was written: by an earlier step, or by the one
/// whose package then runs -- which the module's own record says, not the
/// record of steps before it.
#[derive(Clone, Copy, PartialEq)]
enum Step {
    Earlier,
    This,
}

fn installed_after(
    written: &Written,
    path: &'static str,
    ours: &str,
    theirs: Entry,
    step: Step,
) -> Result<(), String> {
    let mut image = common::image();
    let record = image.recorded();
    let ours = Entry::file(ours.as_bytes().to_vec(), 0o644);
    if atomos_config::schema::in_systemd_s_directories(path) {
        // What is ours there is the unit builder's to place.
        image
            .place_unit(&format!("/{path}"), ours, common::granted())
            .expect("a unit of ours");
    } else {
        image
            .put(&format!("/{path}"), ours)
            .expect("a file of ours");
    }
    if step == Step::Earlier {
        record
            .take_changes(&mut image)
            .expect("in its record's custody");
    }

    let sandbox = Overwriting { path, with: theirs };
    apt::install(
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &sandbox,
            written,
        },
        &Request::of(["something"]).expect("packages by name"),
    )
    .map_err(|error| atomos_error::said(&error))
}

/// A record in which one module wrote one path.
fn guarding(module: atomos_modulekit::module::ModuleId, path: &str) -> Written {
    let mut written = Written::default();
    written.wrote(module, &[path.to_owned()].into_iter().collect());
    written
}

#[test]
fn a_package_that_replaces_one_of_our_files_stops_the_build() {
    let Err(why) = install_over(
        &guarding(atomos_modules::keyboard::ID, "etc/vconsole.conf"),
        "etc/vconsole.conf",
        "KEYMAP=de\n",
        Entry::file("KEYMAP=us\n", 0o644),
    ) else {
        panic!("a file this project wrote was replaced and the build carried on");
    };

    assert!(why.contains("/etc/vconsole.conf"), "{why}");
    assert!(
        why.contains("the keyboard module"),
        "and who wrote it: {why}"
    );
    assert!(why.contains("something"), "and what took it: {why}");
    assert!(
        why.contains("replaceable"),
        "and what to do about it: {why}"
    );
}

#[test]
fn what_this_module_puts_right_after_every_run_is_not_a_package_taking_it() {
    // The machine's identity a maintainer script made, and what a system
    // with no package manager never reads: corrected after every run, and so
    // the module's own doing -- each of the kinds of path it corrects.
    for path in [
        "etc/machine-id",
        "var/lib/dbus/machine-id",
        "etc/passwd-",
        "var/log/dpkg.log",
        "var/cache/debconf/templates.dat",
        "var/log/journal/0123/system.journal",
        "usr/sbin/policy-rc.d",
    ] {
        // A script enables a timer by a link, and a link that starts a unit
        // is all the module takes back in systemd's directories.
        let theirs = if path.starts_with("etc/systemd/") {
            Entry::symlink("/usr/lib/systemd/system/apt-daily.timer")
        } else {
            Entry::file("theirs\n", 0o644)
        };
        install_over(
            &guarding(atomos_modules::identity::ID, path),
            path,
            "ours\n",
            theirs,
        )
        .unwrap_or_else(|why| panic!("{path}: {why}"));
    }
    // Beside them, a path of the same places' that is none of them is ours.
    for path in [
        "etc/machine-info",
        "etc/systemd/system/timers.target.wants/other.timer",
    ] {
        assert!(
            install_over(
                &guarding(atomos_modules::identity::ID, path),
                path,
                "ours\n",
                Entry::file("theirs\n", 0o644),
            )
            .is_err(),
            "{path} was taken and nothing said"
        );
    }
}

#[test]
fn a_symbolic_link_where_a_file_was_is_the_case_this_is_for() {
    // Exactly what happened: not different contents, a different kind of
    // thing, which is the shape a `tmpfiles` rule leaves behind.
    use atomos_modulekit::rootfs::{Content, Owner};

    let Err(why) = install_over(
        &guarding(atomos_modules::keyboard::ID, "etc/vconsole.conf"),
        "etc/vconsole.conf",
        "KEYMAP=de\n",
        Entry {
            content: Content::Symlink("default/keyboard".to_owned()),
            mode: 0o777,
            owner: Owner::ROOT,
            xattrs: BTreeMap::new(),
        },
    ) else {
        panic!("a file became a link and the build carried on");
    };
    assert!(why.contains("/etc/vconsole.conf"), "{why}");
}

#[test]
fn a_path_the_module_that_wrote_it_expects_to_lose_is_left_alone() {
    // The account files are a registry rather than a configuration file: a
    // package's maintainer script adds the system account its service runs as
    // -- as the account module says of each of the four.
    use atomos_modulekit::module::Module as _;
    let account = atomos_modules::account::AccountModule;
    for path in ["etc/passwd", "etc/group", "etc/shadow", "etc/gshadow"] {
        let mut written = Written::expecting(
            account
                .replaceable()
                .iter()
                .map(|path| ((*path).to_owned(), account.id())),
        );
        written.wrote(
            atomos_modules::users::ID,
            &[path.to_owned()].into_iter().collect(),
        );

        install_over(
            &written,
            path,
            "root:x:0:\n",
            Entry::file("root:x:0:\nsystemd-journal:x:101:\n", 0o644),
        )
        .unwrap_or_else(|why| {
            panic!("{path}: a package adding a system account is not a package taking ours: {why}")
        });
    }
}

#[test]
fn what_a_step_wrote_before_its_own_package_ran_is_guarded_too() {
    // The keyboard module writes its file and installs console-setup in one
    // step: a package taking the file it was just given is the same fault.
    let Err(why) = installed_after(
        &Written::default(),
        "etc/vconsole.conf",
        "KEYMAP=de\n",
        Entry::file("KEYMAP=us\n", 0o644),
        Step::This,
    ) else {
        panic!("a package took a file the same step had just written");
    };
    assert!(why.contains("/etc/vconsole.conf"), "{why}");
}

#[test]
fn a_path_expected_to_be_lost_is_left_alone_in_the_step_that_wrote_it() {
    // The account module writes the group file and, in the same step, a
    // package's script adds the system group its service runs as.
    installed_after(
        &Written::expecting([("etc/group".to_owned(), atomos_modules::account::ID)]),
        "etc/group",
        "root:x:0:\n",
        Entry::file("root:x:0:\nsystemd-journal:x:101:\n", 0o644),
        Step::This,
    )
    .expect("a package adding a system group is not a package taking ours");
}

#[test]
fn a_file_nobody_wrote_is_nobody_s_business() {
    // Most of an image is the distribution's, and a package changing its own
    // files is a package doing its job.
    install_over(
        &Written::default(),
        "etc/ld.so.cache",
        "an old cache",
        Entry::file("a new cache", 0o644),
    )
    .expect("nothing here was ours");
}

#[test]
fn a_file_this_very_step_wrote_is_guarded_too() {
    // The case that started it: a module writes its file and then installs the
    // package that applies it. Nothing has recorded that file yet, because the
    // step has not finished.
    let mut image = common::image();
    image
        .write("/etc/default/keyboard", b"XKBLAYOUT=\"de\"\n", 0o644)
        .expect("our file");

    let sandbox = Overwriting {
        path: "etc/default/keyboard",
        with: Entry::file("XKBLAYOUT=\"us\"\n", 0o644),
    };
    let taken = apt::install(
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &sandbox,
            written: &Written::default(),
        },
        &Request::of(["console-setup"]).expect("packages by name"),
    );

    let Err(error) = taken else {
        panic!("the file this step had just written was replaced");
    };
    let why = error.to_string();
    assert!(why.contains("/etc/default/keyboard"), "{why}");
    assert!(
        why.contains("this step"),
        "and it says so rather than naming a module that has not finished: {why}"
    );
}

/// Verifies: REQ-LOGIN-101. Technique: partition. Oracle: specification.
#[test]
fn a_host_key_a_package_s_script_makes_in_the_sandbox_is_taken_out() {
    // openssh-server's script makes host keys as it is installed -- in the
    // sandbox, the same in every image built: taken out after every install,
    // whatever installed it, both halves.
    let mut image = common::image();
    image
        .write("/etc/ssh/sshd_config", b"", 0o644)
        .expect("the package's directory");
    let sandbox = Overwriting {
        path: "etc/ssh/ssh_host_ecdsa_key",
        with: Entry::file("-----BEGIN OPENSSH PRIVATE KEY-----\n", 0o600),
    };
    apt::install(
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &sandbox,
            written: &Written::default(),
        },
        &Request::of(["openssh-server"]).expect("packages by name"),
    )
    .expect("installs");
    assert!(image.read("/etc/ssh/ssh_host_ecdsa_key").is_none());
}

// --- a tree that refuses what the module puts right -------------------------

/// A sandbox whose programs leave the tree as `leave` makes it.
struct Leaving(fn(&mut Rootfs));

impl Sandbox for Leaving {
    fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
        Some(&common::sandboxes::Chooses)
    }

    fn run(&self, image: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
        (self.0)(image);
        Ok(())
    }
}

/// Install one package into `image` with `sandbox`, and say why it failed.
fn refused_in(image: &mut Rootfs, sandbox: &dyn Sandbox) -> String {
    apt::install(
        &mut Build {
            image,
            sources: &common::nothing_to_read(),
            sandbox,
            written: &Written::default(),
        },
        &Request::of(["something"]).expect("packages by name"),
    )
    .expect_err("refused")
    .to_string()
}

#[test]
fn what_the_module_takes_out_before_apt_runs_says_where_the_tree_refused() {
    // A tree whose `/etc/dpkg` is a file: how dpkg installs cannot be said
    // below it, and nothing runs.
    let mut image = common::image();
    image.write("/etc/dpkg", b"a file", 0o644).expect("a file");
    let said = refused_in(&mut image, &Leaving(|_| {}));
    assert!(
        said.contains("writing /etc/dpkg/dpkg.cfg.d/99-atomos"),
        "{said}"
    );
    // And one whose `/var/log` is: no log is made a log of nothing.
    let mut image = common::image();
    image.write("/var/log", b"a file", 0o644).expect("a file");
    let said = refused_in(&mut image, &Leaving(|_| {}));
    assert!(
        said.contains("making /var/log/dpkg.log a log of nothing"),
        "{said}"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn what_the_module_takes_out_after_apt_ran_says_where_the_tree_refused() {
    // The programs left `/var/log` a file: the journal's directory below it
    // cannot be taken out.
    let said = refused_in(
        &mut common::image(),
        &Leaving(|image| {
            image
                .undergo(&[], vec![("var/log".to_owned(), Entry::file("x", 0o644))])
                .expect("a tree");
        }),
    );
    assert!(said.contains("taking /var/log/journal back out"), "{said}");
}

/// A link somewhere else, as a tree records one.
fn a_link() -> Entry {
    Entry {
        content: atomos_modulekit::rootfs::Content::Symlink("/elsewhere".to_owned()),
        ..Entry::file("", 0o777)
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn what_cannot_be_reached_in_a_tree_put_back_unchecked_stops_the_install() {
    // A tree put back as a cached layer is -- restored, with no check of what
    // is above each path -- with a link above what dpkg left: neither a host
    // key nor the answers dpkg asked for below it is taken out through the
    // link.
    let said = refused_in(
        &mut common::image(),
        &Leaving(|image| {
            image
                .restore("/etc/ssh/ssh_host_ed25519_key", Entry::file("k", 0o600))
                .expect("restored");
            image.restore("/etc/ssh", a_link()).expect("restored");
        }),
    );
    assert!(said.contains("taking out the SSH host keys"), "{said}");
    let said = refused_in(
        &mut common::image(),
        &Leaving(|image| {
            image
                .restore("/var/cache/debconf/config.dat", Entry::file("", 0o644))
                .expect("restored");
            image
                .restore("/var/cache/debconf", a_link())
                .expect("restored");
        }),
    );
    assert!(said.contains("emptying /var/cache/debconf"), "{said}");
    // Nor a log file no package ships, below a link a log directory became.
    let said = refused_in(
        &mut common::image(),
        &Leaving(|image| {
            image
                .restore("/var/log/nginx/access.log", Entry::file("", 0o640))
                .expect("restored");
            image.restore("/var/log/nginx", a_link()).expect("restored");
        }),
    );
    assert!(
        said.contains("taking /var/log/nginx/access.log back out"),
        "{said}"
    );
    // Nor a link a package's script made to start a unit for everybody,
    // below a link its `.wants` directory became: the unit builder takes
    // back nothing through a link.
    let said = refused_in(
        &mut common::image(),
        &Leaving(|image| {
            image
                .restore(
                    "/etc/systemd/user/sockets.target.wants/ssh-agent.socket",
                    Entry::symlink("/usr/lib/systemd/user/ssh-agent.socket"),
                )
                .expect("restored");
            image
                .restore("/etc/systemd/user/sockets.target.wants", a_link())
                .expect("restored");
        }),
    );
    assert!(
        said.contains("taking back /etc/systemd/user/sockets.target.wants/ssh-agent.socket"),
        "{said}"
    );
}
