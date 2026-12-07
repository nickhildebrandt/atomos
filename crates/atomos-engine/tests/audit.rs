// SPDX-License-Identifier: Apache-2.0

//! What a finished image must not contain.
//!
//! The positives are easy to write and the **negatives** are the ones that
//! decide whether this is usable: a check that called a certificate or a public
//! key a secret would be a check somebody switches off, and then the image with
//! the real key in it ships.

use atomos_engine::audit;
use atomos_modulekit::Rootfs;
use atomos_modulekit::rootfs::{Entry, Owner};

/// A tree with one file in it.
fn holding(path: &str, contents: &str) -> Rootfs {
    let mut entries = std::collections::BTreeMap::new();
    entries.insert("etc".to_owned(), Entry::directory(0o755));
    entries.insert(path.to_owned(), Entry::file(contents, 0o600));
    Rootfs::seeded(entries).expect("a tree the image can hold")
}

#[test]
fn an_image_with_nothing_in_it_carries_no_secret() {
    assert!(
        audit::fit_to_ship(
            &Rootfs::seeded(std::collections::BTreeMap::new()).expect("a tree the image can hold")
        )
        .is_ok()
    );
}

#[test]
fn every_way_a_private_key_says_so_is_caught() {
    // Three formats, one shape: all of them end the first line the same way.
    // A check that knew only OpenSSH's would miss the certificate key a
    // reverse proxy needs, which is the one somebody will ship by accident.
    for first_line in [
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    ] {
        let image = holding("etc/somewhere.key", &format!("{first_line}\nAAAA\n"));
        let Err(audit::Carries::Secret { path }) = audit::fit_to_ship(&image) else {
            panic!("{first_line} is a private key");
        };
        assert_eq!(path, "/etc/somewhere.key");
    }
}

#[test]
fn the_refusal_says_what_to_do_about_it() {
    // A build that stops without saying what to do is a build somebody works
    // around, and the way around this one is to commit a secret.
    let image = holding(
        "etc/ssl/private/site.key",
        "-----BEGIN PRIVATE KEY-----\nAAAA\n",
    );
    let Err(carries) = audit::fit_to_ship(&image) else {
        panic!("that is a private key");
    };
    let said = carries.to_string();
    assert!(said.contains("/etc/ssl/private/site.key"), "{said}");
    assert!(said.contains("vault"), "{said}");
    assert!(said.contains("keys: [generate]"), "{said}");
}

#[test]
fn what_is_not_a_private_key_is_not_refused() {
    // Everything an image is *supposed* to carry that looks adjacent. A false
    // positive here would stop a build that is doing nothing wrong -- and the
    // ssl certificates in the base image mean it would stop every build.
    for (path, contents) in [
        (
            "etc/ssl/certs/ca.pem",
            "-----BEGIN CERTIFICATE-----\nAAAA\n",
        ),
        (
            "etc/ssl/certs/pub.pem",
            "-----BEGIN PUBLIC KEY-----\nAAAA\n",
        ),
        (
            "home/nick/.ssh/authorized_keys",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 nick@gw\n",
        ),
        (
            "etc/ssh/ssh_host_ed25519_key.pub",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 root@gw\n",
        ),
        (
            "usr/share/doc/openssl/README",
            "A private key is written with -----BEGIN and a footer.\n",
        ),
    ] {
        let image = holding(path, contents);
        assert!(
            audit::fit_to_ship(&image).is_ok(),
            "{path} is not private key material"
        );
    }
}

#[test]
fn a_name_that_looks_like_a_key_is_not_one() {
    // The check is about contents. A directory called `private` and a link
    // called `id_ed25519` are not secrets, and treating a name as evidence is
    // how a check earns a reputation for crying wolf.
    let mut image =
        Rootfs::seeded(std::collections::BTreeMap::new()).expect("a tree the image can hold");
    image
        .directory(
            "/etc/ssl/private",
            0o700,
            atomos_modulekit::rootfs::Owner::ROOT,
        )
        .expect("a directory");
    image
        .link("/root/id_ed25519", "../etc/ssl/private/nothing")
        .expect("a link");
    assert!(audit::fit_to_ship(&image).is_ok());
}

#[test]
fn a_key_after_the_certificates_in_a_bundle_is_found() {
    // A certificate, its chain, and the key last, in one file: what lighttpd
    // and HAProxy read, and the case in which the key is nowhere near the top.
    let certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".repeat(8);
    let image = holding(
        "etc/ssl/private/site.pem",
        &format!("{certificate}-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n"),
    );
    assert!(audit::fit_to_ship(&image).is_err());
}

#[test]
fn the_words_without_a_key_are_not_one() {
    // A library that reads keys carries the words as a constant, and a script
    // that looks for them carries them in a line that opens nothing: neither is
    // a key, and refusing either would refuse every image with OpenSSL in it.
    let mut library = b"\x7fELF\x02\x01\x01\x00".to_vec();
    library.extend_from_slice(&[0; 4096]);
    library.extend_from_slice(b"\x00-----BEGIN PRIVATE KEY-----\x00");
    let mut image =
        Rootfs::seeded(std::collections::BTreeMap::new()).expect("a tree the image can hold");
    image
        .write("/usr/lib/x86_64-linux-gnu/libcrypto.so.3", &library, 0o644)
        .expect("written");
    assert!(audit::fit_to_ship(&image).is_ok(), "a library");

    let script = holding(
        "usr/sbin/check-keys",
        "#!/bin/sh\ngrep -q -- '-----BEGIN PRIVATE KEY-----' \"$1\" && echo found\n",
    );
    assert!(audit::fit_to_ship(&script).is_ok(), "a script");
}

// --- who this machine is -----------------------------------------------

#[test]
fn an_identity_the_build_decided_is_refused() {
    // Both files, because they are the same mistake in two places: systemd's,
    // which a maintainer script fills in the sandbox, and D-Bus's, which no
    // package owns and which `dbus-uuidgen --ensure` writes.
    for path in ["etc/machine-id", "var/lib/dbus/machine-id"] {
        let image = holding(path, "eb4a1f1bbd9c4f0e8b2e1d0c6a5b4c3d\n");
        let Err(audit::Carries::Identity { path: named, .. }) = audit::fit_to_ship(&image) else {
            panic!("{path} is an identity this image would carry");
        };
        assert_eq!(named, format!("/{path}"));
    }
}

#[test]
fn the_refusal_says_where_the_machine_writes_its_own() {
    let image = holding("var/lib/dbus/machine-id", "eb4a1f1bbd9c4f0e\n");
    let said = audit::fit_to_ship(&image)
        .expect_err("an identity")
        .to_string();
    assert!(said.contains("/etc/machine-id"), "{said}");
    assert!(said.contains("first boot"), "{said}");

    // And for systemd's own, not to point it at itself.
    let image = holding("etc/machine-id", "eb4a1f1bbd9c4f0e\n");
    let said = audit::fit_to_ship(&image)
        .expect_err("an identity")
        .to_string();
    assert!(!said.contains("point it at"), "{said}");
    assert!(said.contains("Empty it"), "{said}");
}

#[test]
fn an_empty_machine_id_is_what_an_image_is_supposed_to_have() {
    // Empty is systemd's own way of saying "make one on the first boot", so it
    // is not only allowed, it is what the identity module writes.
    assert!(audit::fit_to_ship(&holding("etc/machine-id", "")).is_ok());
    assert!(audit::fit_to_ship(&holding("etc/machine-id", "\n")).is_ok());
}

#[test]
fn a_link_carries_no_identity() {
    // Which is why D-Bus's copy becomes one: whatever reads the legacy path
    // reads this machine's identity, and the image carries nothing.
    let mut image =
        Rootfs::seeded(std::collections::BTreeMap::new()).expect("a tree the image can hold");
    image
        .write("/etc/machine-id", b"", 0o444)
        .expect("the empty one");
    image
        .link("/var/lib/dbus/machine-id", "/etc/machine-id")
        .expect("a link");
    assert!(audit::fit_to_ship(&image).is_ok());
}

// --- what anybody may write to -----------------------------------------

#[test]
fn a_file_anybody_may_write_to_is_refused() {
    let mut entries = std::collections::BTreeMap::new();
    entries.insert(
        "etc/somebodys.conf".to_owned(),
        Entry::file("anything at all\n", 0o666),
    );
    let Err(audit::Carries::Writable { path, mode }) =
        audit::fit_to_ship(&Rootfs::seeded(entries).expect("a tree the image can hold"))
    else {
        panic!("0666 is a file any account can replace");
    };
    assert_eq!(path, "/etc/somebodys.conf");
    assert_eq!(mode, 0o666);
}

#[test]
fn a_shared_temporary_directory_says_so_with_the_sticky_bit() {
    // 1777 is the one case where world-write is right: anybody may create and
    // only the owner may remove. `/tmp` has been that since before any of this.
    let mut entries = std::collections::BTreeMap::new();
    entries.insert("tmp".to_owned(), Entry::directory(0o1777));
    entries.insert("var/tmp".to_owned(), Entry::directory(0o1777));
    entries.insert("dev/shm".to_owned(), Entry::directory(0o1777));
    assert!(
        audit::fit_to_ship(&Rootfs::seeded(entries).expect("a tree the image can hold")).is_ok()
    );

    // And without it, the same directory is one anybody can empty.
    let mut entries = std::collections::BTreeMap::new();
    entries.insert("tmp".to_owned(), Entry::directory(0o777));
    assert!(
        audit::fit_to_ship(&Rootfs::seeded(entries).expect("a tree the image can hold")).is_err()
    );

    // On a file the bit says nothing of the kind: 1666 is a file anybody can
    // replace.
    let mut entries = std::collections::BTreeMap::new();
    entries.insert("etc/shared.conf".to_owned(), Entry::file("x", 0o1666));
    assert!(
        audit::fit_to_ship(&Rootfs::seeded(entries).expect("a tree the image can hold")).is_err()
    );
}

#[test]
fn a_symbolic_link_is_not_a_thing_with_a_mode() {
    // Every symbolic link is 0777 on Linux and the kernel reads the permissions
    // of what it points at. A check that took the link's own mode seriously
    // would refuse `/bin`, `/etc/localtime` and two hundred others in any
    // Debian image -- which is how a rule like this gets switched off.
    let mut image =
        Rootfs::seeded(std::collections::BTreeMap::new()).expect("a tree the image can hold");
    image.link("/bin", "usr/bin").expect("the link Debian has");
    image
        .link("/etc/localtime", "/usr/share/zoneinfo/UTC")
        .expect("and another");
    assert!(audit::fit_to_ship(&image).is_ok());
}

// --- what a module may not write ---------------------------------------

#[test]
fn a_module_that_writes_a_packaged_unit_stops_the_build() {
    // §12a, the one rule in this project that is not negotiable: a unit a
    // package shipped stays as it was shipped. Whether it *starts* is this
    // project's decision and lives in /etc; the file is the distribution's.
    //
    // The record this reads is the same one the anti-clobber check uses, the
    // other way round: there it asks which module a package overwrote, here it
    // asks which packaged unit a module wrote.
    use atomos_engine::{plan, run};
    use atomos_modulekit::{Build, Module, Registry, Sources, Step};

    #[derive(Debug)]
    struct Impatient;

    impl Module for Impatient {
        fn id(&self) -> &'static str {
            "impatient"
        }
        fn cache_epoch(&self) -> u64 {
            1
        }
        fn installs_packages(&self) -> bool {
            false
        }
        fn steps(
            &self,
            _: &atomos_config::Config,
            _: &atomos_modulekit::Generated,
        ) -> Result<Vec<Step>, atomos_modulekit::Error> {
            Ok(vec![
                Step::new(
                    "impatient",
                    "fix somebody else's unit",
                    atomos_modulekit::Limit::minutes(1),
                )
                .reads_nothing()
                .writes(atomos_modulekit::Place::path(
                    "/usr/lib/systemd/system/ssh.service",
                )),
            ])
        }
        fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), atomos_modulekit::Error> {
            build
                .image
                .write(
                    "/usr/lib/systemd/system/ssh.service",
                    b"[Service]\nExecStart=/usr/sbin/sshd -D\n",
                    0o644,
                )
                .map_err(|source| {
                    atomos_modulekit::Error::tree("impatient", "editing a unit", source)
                })
        }
    }

    let config = atomos_config::parse("gw.yaml", "name: gw\n").expect("it parses");
    let mut registry = Registry::new();
    registry.add(Box::new(Impatient)).expect("one module");
    let aux = plan::Auxiliary::new();
    let plan = plan::derive(&config, &registry, &aux).expect("a plan");

    let mut image =
        Rootfs::seeded(std::collections::BTreeMap::new()).expect("a tree the image can hold");
    let Err(error) = run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &atomos_modulekit::sandbox::Refusing,
        &atomos_engine::store::Cache::none(),
    ) else {
        panic!("a module may not write where a package's units live");
    };
    let said = error.to_string();
    assert!(said.contains("impatient"), "{said}");
    assert!(said.contains("ssh.service"), "{said}");
    assert!(said.contains("§12a"), "{said}");
    assert!(
        said.contains("whether it starts"),
        "and it says what the module should have done instead: {said}"
    );
}

/// A tree with units written for the machine and units a package shipped.
fn units(written: &[(&str, bool)], shipped: &[(&str, &str)]) -> Rootfs {
    let mut tree = Rootfs::new();
    for (name, contents) in shipped {
        tree.put(
            &format!("/usr/lib/systemd/system/{name}"),
            Entry::file(*contents, 0o644),
        )
        .expect("shipped");
    }
    for (name, as_a_file) in written {
        let path = format!("/etc/systemd/system/{name}");
        if *as_a_file {
            tree.put(&path, Entry::file("[Service]\n", 0o644))
                .expect("written");
        } else {
            tree.link(&path, "/usr/lib/systemd/system/ssh.service")
                .expect("linked");
        }
    }
    tree
}

#[test]
fn a_unit_written_in_a_packaged_ones_place_is_refused() {
    let ssh = "[Unit]\nDescription=OpenBSD Secure Shell server\n[Install]\nAlias=sshd.service\n";

    // Under the name a package's unit has -- whichever came first.
    let Err(audit::Carries::InPlaceOf { path, unit }) = audit::fit_to_ship(&units(
        &[("chrony-wait.service", true)],
        &[("chrony-wait.service", "")],
    )) else {
        panic!("a unit in the place of chrony-wait");
    };
    assert_eq!(
        (path.as_str(), unit.as_str()),
        (
            "/etc/systemd/system/chrony-wait.service",
            "chrony-wait.service"
        )
    );

    // Under the name a packaged unit is known by.
    let Err(audit::Carries::InPlaceOf { unit, .. }) =
        audit::fit_to_ship(&units(&[("sshd.service", true)], &[("ssh.service", ssh)]))
    else {
        panic!("a unit in the place of ssh's alias");
    };
    assert_eq!(unit, "sshd.service");

    // The link enabling makes for that alias is not a unit of its own, and a
    // unit with a name of its own takes nobody's place.
    assert!(
        audit::fit_to_ship(&units(&[("sshd.service", false)], &[("ssh.service", ssh)])).is_ok()
    );
    assert!(
        audit::fit_to_ship(&units(
            &[("metrics.service", true)],
            &[("ssh.service", ssh)]
        ))
        .is_ok()
    );
}

#[test]
fn of_several_keys_the_first_in_path_order_is_named() {
    // Every file is read on every core, in shares: which key is named must not
    // depend on which core got there first. Enough files that there are
    // shares, and keys in the last of them and in an early one.
    let mut entries = std::collections::BTreeMap::new();
    entries.insert("etc".to_owned(), Entry::directory(0o755));
    for index in 0..2000 {
        entries.insert(format!("etc/f{index:05}"), Entry::file("nothing\n", 0o644));
    }
    let key = "-----BEGIN PRIVATE KEY-----\nAAAA\n";
    entries.insert("etc/f01999".to_owned(), Entry::file(key, 0o600));
    entries.insert("etc/f00123".to_owned(), Entry::file(key, 0o600));
    let image = Rootfs::seeded(entries).expect("a tree the image can hold");
    for _ in 0..5 {
        let Err(audit::Carries::Secret { path }) = audit::fit_to_ship(&image) else {
            panic!("two keys in it");
        };
        assert_eq!(path, "/etc/f00123");
    }
}

#[test]
fn a_key_in_text_that_is_not_utf8_is_found_the_long_way() {
    // The quick question needs UTF-8; a file in another encoding with a key in
    // it is read line by line as before, not passed over.
    let mut contents = b"caf\xe9\n".to_vec();
    contents.extend_from_slice(b"-----BEGIN PRIVATE KEY-----\nAAAA\n");
    let mut entries = std::collections::BTreeMap::new();
    entries.insert("etc".to_owned(), Entry::directory(0o755));
    entries.insert("etc/latin1.pem".to_owned(), Entry::file(contents, 0o600));
    let image = Rootfs::seeded(entries).expect("a tree the image can hold");
    assert!(matches!(
        audit::fit_to_ship(&image),
        Err(audit::Carries::Secret { .. })
    ));
}

/// A tree whose dpkg status holds these paragraphs.
fn installed(paragraphs: &[&str]) -> Rootfs {
    let mut entries = std::collections::BTreeMap::new();
    for directory in ["var", "var/lib", "var/lib/dpkg"] {
        entries.insert(directory.to_owned(), Entry::directory(0o755));
    }
    entries.insert(
        "var/lib/dpkg/status".to_owned(),
        Entry::file(paragraphs.join("\n\n"), 0o644),
    );
    Rootfs::seeded(entries).expect("a tree the image can hold")
}

/// Debian's rsyslog, as dpkg records it installed: what it provides is what
/// makes it a log daemon, and the description runs over several lines.
const RSYSLOG: &str = "Package: rsyslog\n\
    Status: install ok installed\n\
    Version: 8.2504.0-1\n\
    Provides: linux-kernel-log-daemon, system-log-daemon\n\
    Depends: libc6 (>= 2.38), libsystemd0 (>= 209)\n\
    Description: reliable system and kernel logging daemon\n \
    Rsyslog is a multi-threaded implementation of syslogd.\n \
    Provides: nothing, this is the description";

const LOGROTATE: &str = "Package: logrotate\n\
    Status: install ok installed\n\
    Depends: cron | anacron | cron-daemon | systemd-sysv, libacl1, libc6 (>= 2.38)";

#[test]
fn a_log_daemon_is_refused_naming_what_brought_it() {
    // What an operator would change is the package they asked for, so that is
    // the one the refusal ends with -- found through the virtual name it
    // depends on, which is how most packages ask for a log daemon.
    let image = installed(&[
        "Package: libc6\nStatus: install ok installed",
        RSYSLOG,
        "Package: sympa\nStatus: install ok installed\nVersion: 6.2\n\
         Depends: libc6:amd64 (>= 2.34), rsyslog | system-log-daemon",
    ]);
    let Err(refused) = audit::fit_to_ship(&image) else {
        panic!("rsyslog is a log daemon");
    };
    let audit::Carries::OwnLog {
        package,
        what,
        wanted_by,
    } = &refused
    else {
        panic!("refused for something else: {refused}");
    };
    assert_eq!(package, "rsyslog");
    assert_eq!(*what, "a log daemon");
    assert_eq!(wanted_by.as_deref(), Some("sympa"));
    let said = refused.to_string();
    assert!(said.contains("which sympa depends on"), "{said}");
    assert!(said.contains("journal"), "{said}");
    assert!(said.ends_with("Take sympa out of `packages`"), "{said}");
}

#[test]
fn log_rotation_is_refused_and_named_when_nothing_asked_for_it() {
    let Err(refused) = audit::fit_to_ship(&installed(&[LOGROTATE])) else {
        panic!("logrotate rotates logs");
    };
    let said = refused.to_string();
    assert!(
        said.starts_with("the finished image holds logrotate, which rotates log files, and"),
        "{said}"
    );
    assert!(said.ends_with("Take logrotate out of `packages`"), "{said}");
}

#[test]
fn what_only_resembles_a_log_daemon_is_not_refused() {
    // A rule that stopped a build doing nothing wrong is a rule somebody
    // switches off. Removed with its configuration kept is not installed; a
    // package that only recommends or suggests one did not bring it; busybox
    // has a syslogd in it and provides no log daemon; and a description that
    // says "Provides:" on a line of its own is a description.
    let image = installed(&[
        "Package: rsyslog\nStatus: deinstall ok config-files\n\
         Provides: linux-kernel-log-daemon, system-log-daemon",
        "Package: busybox\nStatus: install ok installed",
        "Package: nginx\nStatus: install ok installed\nRecommends: logrotate\n\
         Suggests: rsyslog | system-log-daemon",
        "Package: logrotate-doc\nStatus: install ok installed",
        "Package: notes\nStatus: install ok installed\nDescription: words\n \
         Provides: system-log-daemon",
    ]);
    assert!(audit::fit_to_ship(&image).is_ok());
}

#[test]
fn an_image_without_a_package_database_holds_no_log_daemon() {
    assert!(audit::fit_to_ship(&holding("etc/hostname", "gw01\n")).is_ok());
}

/// A Debian tree as far as starting a program goes: `/bin` a link to
/// `usr/bin`, a program there, one reached through the alternatives, one
/// that may not be run -- and these units written for the machine.
fn starting(units: &[(&str, &str)]) -> Rootfs {
    let mut tree = Rootfs::new();
    tree.link("/bin", "usr/bin").expect("linked");
    tree.put("/usr/bin/worker", Entry::file("\x7fELF", 0o755))
        .expect("a program");
    tree.put("/usr/bin/editor.real", Entry::file("\x7fELF", 0o755))
        .expect("a program");
    tree.link("/etc/alternatives/editor", "/usr/bin/editor.real")
        .expect("linked");
    tree.link("/usr/bin/editor", "../../etc/alternatives/editor")
        .expect("linked");
    tree.put("/usr/bin/notes", Entry::file("#!/bin/sh\n", 0o644))
        .expect("a file");
    // What a package's unit starts is the package's: not asked.
    tree.put(
        "/usr/lib/systemd/system/packaged.service",
        Entry::file("[Service]\nExecStart=/usr/bin/gone\n", 0o644),
    )
    .expect("shipped");
    for (path, contents) in units {
        tree.put(
            &format!("/etc/systemd/system/{path}"),
            Entry::file(*contents, 0o644),
        )
        .expect("written");
    }
    tree
}

#[test]
fn a_service_that_starts_what_the_image_does_not_have_is_refused() {
    let refused = |units: &[(&str, &str)]| match audit::fit_to_ship(&starting(units)) {
        Err(audit::Carries::Unstartable { unit, program, why }) => Some((unit, program, why)),
        Ok(()) => None,
        Err(other) => panic!("refused for something else: {other}"),
    };
    // Each line that starts something, past what systemd reads before the
    // path; a unit and a drop-in over one alike.
    for (path, line) in [
        ("site.service", "ExecStart=/usr/bin/busybox httpd -f"),
        ("site.service", "ExecStartPre=-/usr/bin/busybox true"),
        ("site.service", "ExecStopPost=+@/usr/bin/busybox busybox"),
        ("site.service", "ExecReload=!!/usr/bin/busybox"),
        ("ssh.service.d/atomos.conf", "ExecStart=/usr/bin/busybox"),
        // By its name alone, as systemd searches for it.
        ("site.service", "ExecStart=busybox httpd"),
    ] {
        assert_eq!(
            refused(&[(path, &format!("[Service]\n{line}\n"))]),
            Some((
                format!("/etc/systemd/system/{path}"),
                if line.contains("=busybox") {
                    "busybox".to_owned()
                } else {
                    "/usr/bin/busybox".to_owned()
                },
                "which the image does not have"
            )),
            "{path}: {line}"
        );
    }
    // There, and not to be run.
    assert_eq!(
        refused(&[("notes.service", "[Service]\nExecStart=/usr/bin/notes\n")]),
        Some((
            "/etc/systemd/system/notes.service".to_owned(),
            "/usr/bin/notes".to_owned(),
            "which is not executable"
        ))
    );
    // Found through every link on the way, and by name in each directory
    // systemd searches.
    for line in [
        "ExecStart=/usr/bin/worker --once",
        "ExecStart=/bin/worker",
        "ExecStart=/usr/bin/editor",
        "ExecStart=-worker",
        // What only the machine resolves, and the empty value that takes
        // back a line below.
        "ExecStart=%h/bin/tool",
        "ExecStart=${TOOL}",
        "ExecStart=",
        // A shell's to run, whose first word may be its own.
        "ExecStart=|cd /srv && busybox httpd",
        "ExecStart=-|cd /srv",
        // Not a line that starts anything.
        "# ExecStart=/usr/bin/busybox",
        "Description=ExecStart=/usr/bin/busybox",
    ] {
        assert_eq!(
            refused(&[("site.service", &format!("[Service]\n{line}\n"))]),
            None,
            "{line}"
        );
    }
    // Neither is anything but a service or a drop-in over one.
    assert_eq!(
        refused(&[
            ("nightly.timer", "[Timer]\nExecStart=/usr/bin/busybox\n"),
            ("site.service.d/notes.txt", "ExecStart=/usr/bin/busybox\n"),
        ]),
        None
    );
}

/// A tree whose accounts are root and `messagebus` (100, group 101), with
/// `entry` at `path`.
fn accounted(path: &str, entry: Entry) -> Rootfs {
    let mut entries = std::collections::BTreeMap::new();
    entries.insert("etc".to_owned(), Entry::directory(0o755));
    entries.insert(
        "etc/passwd".to_owned(),
        Entry::file(
            "root:x:0:0:root:/root:/bin/sh\nmessagebus:x:100:101::/nonexistent:/usr/sbin/nologin\n",
            0o644,
        ),
    );
    entries.insert(
        "etc/group".to_owned(),
        Entry::file("root:x:0:\nmessagebus:x:101:\n", 0o644),
    );
    let mut above = String::new();
    for part in path
        .split('/')
        .collect::<Vec<_>>()
        .split_last()
        .map_or(&[][..], |(_, a)| a)
    {
        if !above.is_empty() {
            above.push('/');
        }
        above.push_str(part);
        entries
            .entry(above.clone())
            .or_insert_with(|| Entry::directory(0o755));
    }
    entries.insert(path.to_owned(), entry);
    Rootfs::seeded(entries).expect("a tree the image can hold")
}

#[test]
fn every_owner_is_root_or_an_account_and_a_group_the_image_defines() {
    // M15.6: an owner the image does not define is given to whichever
    // account is made with that id later.
    let file = || Entry::file("x", 0o644);
    for owner in [Owner::ROOT, Owner::user(100, 101), Owner::user(0, 101)] {
        let image = accounted("usr/lib/dbus", file().owned_by(owner));
        let audited = audit::fit_to_ship(&image);
        assert!(audited.is_ok(), "{owner:?}: {audited:?}");
    }
    for (owner, what, id) in [
        (Owner::user(1000, 101), "user", 1000),
        (Owner::user(100, 4242), "group", 4242),
        // The group's id taken for a user's: each table is its own.
        (Owner::user(101, 101), "user", 101),
    ] {
        let image = accounted("usr/lib/dbus", file().owned_by(owner));
        let Err(carries) = audit::fit_to_ship(&image) else {
            panic!("{owner:?} is nobody here");
        };
        assert!(
            matches!(&carries, audit::Carries::Unowned { path, what: said, id: number, .. }
                if path == "/usr/lib/dbus" && *said == what && *number == id),
            "{carries:?}"
        );
        assert!(carries.to_string().contains("/etc/"), "{carries}");
    }
    // A container's files in the store the build bakes its images into are
    // its own ids: a layer's as it was pulled, and a layer's moved into the
    // range no account is -- here as a merge tier's build found them.
    for owner in [
        Owner::user(33, 33),
        Owner::user(1_048_576, 1_048_618),
        Owner::user(1_433_665_536, 1_433_665_536),
        Owner::user(217_120_768, 217_120_810),
    ] {
        let stored = accounted(
            "usr/lib/containers/storage/overlay/a/diff/etc/shadow",
            file().owned_by(owner),
        );
        let audited = audit::fit_to_ship(&stored);
        assert!(audited.is_ok(), "{owner:?}: {audited:?}");
    }
    // Past that range is nobody's, in the store too; and Podman's own store
    // is memory on the machine, where the image has nothing to except.
    for (path, owner, id) in [
        (
            "usr/lib/containers/storage/x",
            Owner::user(0x7000_0000, 0),
            0x7000_0000,
        ),
        (
            "usr/lib/containers/storage/x",
            Owner::user(0, 0x0007_0000),
            0x0007_0000,
        ),
        (
            "usr/lib/containers/storagex",
            Owner::user(1_048_576, 0),
            1_048_576,
        ),
        (
            "var/lib/containers/storage/x",
            Owner::user(1_048_576, 0),
            1_048_576,
        ),
    ] {
        let Err(carries) = audit::fit_to_ship(&accounted(path, file().owned_by(owner))) else {
            panic!("{path}, {owner:?} is nobody's");
        };
        assert!(
            matches!(&carries, audit::Carries::Unowned { id: number, .. } if *number == id),
            "{carries:?}"
        );
    }
}

#[test]
fn no_file_carries_the_sandbox_s_record_of_its_owner() {
    let image = accounted(
        "usr/bin/labelled",
        Entry::file("x", 0o755).with_xattr("user.atomos.owner", b"42:42".to_vec()),
    );
    let Err(carries) = audit::fit_to_ship(&image) else {
        panic!("the record was shipped");
    };
    assert!(
        matches!(&carries, audit::Carries::OwnerRecord { path, .. } if path == "/usr/bin/labelled"),
        "{carries:?}"
    );
    // Not even in the container store.
    let stored = accounted(
        "usr/lib/containers/storage/x",
        Entry::file("x", 0o644).with_xattr("user.atomos.owner", b"0:0".to_vec()),
    );
    assert!(audit::fit_to_ship(&stored).is_err());
}
