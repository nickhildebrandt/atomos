// SPDX-License-Identifier: Apache-2.0

//! What a finished image must not contain.
//!
//! The positives are easy to write and the **negatives** are the ones that
//! decide whether this is usable: a check that called a certificate or a public
//! key a secret would be a check somebody switches off, and then the image with
//! the real key in it ships.

use atomos_engine::audit::{self, Unread};
use atomos_modulekit::rootfs::{Entry, Owner, Rootfs};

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
    // What a package's script made is the catalogue's to take out, and a
    // package it is missing from is reported, so that it is added: the
    // advice names what there is, and no step a configuration cannot write.
    assert!(
        said.contains("report the package to atomos, so that it is added"),
        "{said}"
    );
    assert!(said.contains("docs/modules/apt.md"), "{said}");
    assert!(!said.contains("in a step"), "{said}");
}

#[test]
fn what_is_not_a_private_key_is_not_refused() {
    // Everything an image is *supposed* to carry that looks adjacent. A false
    // positive here would stop a build that is doing nothing wrong -- and the
    // ssl certificates in the root mean it would stop every build.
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
            "etc/atomos/ssh/nick",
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
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module;
    use atomos_modulekit::registry::Registry;
    use atomos_modulekit::sources::Sources;
    use atomos_modulekit::step::Step;

    #[derive(Debug)]
    struct Impatient;

    impl Module for Impatient {
        fn id(&self) -> atomos_modulekit::module::ModuleId {
            atomos_modulekit::module::ModuleId::new("impatient")
        }
        fn steps(
            &self,
            _: &atomos_config::schema::Config,
            _: &atomos_modulekit::material::Generated,
        ) -> Result<Vec<Step>, atomos_modulekit::module::Error> {
            Ok(vec![
                Step::new(
                    atomos_modulekit::module::ModuleId::new("impatient"),
                    "fix somebody else's unit",
                    atomos_modulekit::limit::Limit::minutes(1),
                )
                .reads_nothing()
                .writes(atomos_modulekit::effects::Place::path(
                    "/usr/lib/systemd/system/ssh.service",
                )),
            ])
        }
        fn run(
            &self,
            _: &Step,
            build: &mut Build<'_>,
        ) -> Result<(), atomos_modulekit::module::Error> {
            build
                .image
                .write(
                    "/usr/lib/systemd/system/ssh.service",
                    b"[Service]\nExecStart=/usr/sbin/sshd -D\n",
                    0o644,
                )
                .map_err(|source| {
                    atomos_modulekit::module::Error::tree(
                        atomos_modulekit::module::ModuleId::new("impatient"),
                        "editing a unit",
                        source,
                    )
                })
        }
    }

    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let registry = Registry::new(vec![Box::new(Impatient)], |_| {
        atomos_modulekit::registry::Derived::new(1, false)
    })
    .expect("one module");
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
            // Root, in a PID namespace of its own, stopped by the signal
            // that reaches it there.
            tree.put(
                &path,
                Entry::file("[Service]\nPrivatePIDs=yes\nKillSignal=SIGKILL\n", 0o644),
            )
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
        &[("nftables.service", true)],
        &[("nftables.service", "")],
    )) else {
        panic!("a unit in the place of nftables");
    };
    assert_eq!(
        (path.as_str(), unit.as_str()),
        ("/etc/systemd/system/nftables.service", "nftables.service")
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
        panic!(
            "refused for something else: {}",
            atomos_error::said(&refused)
        );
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

/// Technique: one case per state dpkg keeps a package's files in; oracle:
/// dpkg(1), by which a package half-configured or with triggers pending has
/// its files on the disk as one installed has. The reader before decision
/// 0273 took only a status ending in `installed`, and passed these over.
#[test]
fn a_log_daemon_whose_files_are_on_the_disk_is_refused_in_every_state() {
    for state in [
        "half-installed",
        "unpacked",
        "half-configured",
        "triggers-awaited",
        "triggers-pending",
        "installed",
    ] {
        let image =
            installed(&[&RSYSLOG.replace("install ok installed", &format!("install ok {state}"))]);
        assert!(
            matches!(
                audit::fit_to_ship(&image),
                Err(audit::Carries::OwnLog { .. })
            ),
            "{state}"
        );
    }
}

/// Technique: invalid inputs at the reader's boundary, one per rule broken;
/// oracle: Debian Policy 5.1, which a line of no field and no continuation
/// breaks, and 7.1 and 7.5, which a relationship of no package and a
/// virtual package provided at no exact version break.
#[test]
fn a_package_database_that_does_not_read_is_refused() {
    for paragraph in [
        "Package: rsyslog\nnot a field",
        "Package: rsyslog\nStatus: install ok installed\nDepends: (= 1)",
        "Package: rsyslog\nStatus: install ok installed\nProvides: system-log-daemon (>= 1)",
    ] {
        let image = installed(&[paragraph]);
        let Err(refused) = audit::fit_to_ship(&image) else {
            panic!("a database that does not read: {paragraph:?}");
        };
        let said = atomos_error::said(&refused);
        assert!(matches!(refused, audit::Carries::Database { .. }), "{said}");
        assert!(
            refused.to_string().contains("/var/lib/dpkg/status"),
            "{said}"
        );
    }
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
    // Every service of root's in a PID namespace of its own, and stopped by
    // the signal that reaches it there, by the drop-in systemd reads for
    // each.
    tree.put(
        "/etc/systemd/system/service.d/00-pids.conf",
        Entry::file("[Service]\nPrivatePIDs=yes\nKillSignal=SIGKILL\n", 0o644),
    )
    .expect("written");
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
        Err(other) => panic!("refused for something else: {}", atomos_error::said(&other)),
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
    // There, and not to be run: by its path, and by its name where no file
    // of it may be run (systemd's `EACCES`).
    for (line, program) in [
        ("ExecStart=/usr/bin/notes", "/usr/bin/notes"),
        ("ExecStart=notes", "notes"),
    ] {
        assert_eq!(
            refused(&[("notes.service", &format!("[Service]\n{line}\n"))]),
            Some((
                "/etc/systemd/system/notes.service".to_owned(),
                program.to_owned(),
                "which is not executable"
            )),
            "{line}"
        );
    }
    // What the image decides, as systemd does: a system manager's home is
    // `/root` whatever `User=` says (systemd.unit(5) "Specifiers"), and a
    // program is no variable's -- `config_parse_exec` searches for one of
    // that name, which no unit starts; nor does a relative path, which it
    // refuses.
    for (line, program) in [
        ("ExecStart=%h/bin/tool", "/root/bin/tool"),
        ("ExecStart=${TOOL}", "${TOOL}"),
        ("ExecStart=bin/busybox", "bin/busybox"),
    ] {
        assert_eq!(
            refused(&[("site.service", &format!("[Service]\n{line}\n"))]),
            Some((
                "/etc/systemd/system/site.service".to_owned(),
                program.to_owned(),
                "which the image does not have"
            )),
            "{line}"
        );
    }
    // Found through every link on the way, and by name in each directory
    // systemd searches.
    for line in [
        "ExecStart=/usr/bin/worker --once",
        "ExecStart=/bin/worker",
        "ExecStart=/usr/bin/editor",
        "ExecStart=-worker",
        // What only the machine resolves, and the empty value that takes
        // back a line below.
        "ExecStart=/srv/%H/tool",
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
    // A shell's line is not asked whether its program is there -- its first
    // word may be the shell's own -- but it is a makeshift, and refused as
    // one by the rule that reads the tree the package tooling left.
    for line in ["ExecStart=|cd /srv && busybox httpd", "ExecStart=-|cd /srv"] {
        assert!(
            matches!(
                audit::every_makeshift_is_listed(
                    &starting(&[("site.service", &format!("[Service]\n{line}\n"))]),
                    &std::collections::BTreeSet::new()
                ),
                Err(audit::Carries::Makeshift { count: 1, .. })
            ),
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

#[test]
fn a_package_s_service_the_image_enables_starts_what_the_image_has() {
    // The unit is the package's; the link the image's preset made names it.
    let shipped = |line: &str, linked: bool| {
        let mut tree = starting(&[]);
        tree.put(
            "/usr/lib/systemd/system/daemon.service",
            Entry::file(format!("[Service]\n{line}\n"), 0o644),
        )
        .expect("shipped");
        if linked {
            for directory in ["multi-user.target.wants", "timers.target.wants"] {
                tree.put(
                    &format!("/etc/systemd/system/{directory}"),
                    Entry::directory(0o755),
                )
                .expect("made");
            }
            // Beside it, a mask, links whose unit is gone and one to a unit
            // of this machine's own: none starts a package's to look for.
            for (link, target) in [
                (
                    "/etc/systemd/system/multi-user.target.wants/daemon.service",
                    "/usr/lib/systemd/system/daemon.service",
                ),
                ("/etc/systemd/system/masked.service", "/dev/null"),
                (
                    "/etc/systemd/system/multi-user.target.wants/gone.service",
                    "/usr/lib/systemd/system/gone.service",
                ),
                (
                    "/etc/systemd/system/timers.target.wants/gone.timer",
                    "/usr/lib/systemd/system/gone.timer",
                ),
                (
                    "/etc/systemd/system/multi-user.target.wants/own.service",
                    "../own.service",
                ),
            ] {
                tree.link(link, target).expect("linked");
            }
        }
        match audit::fit_to_ship(&tree) {
            Err(audit::Carries::Unstartable { unit, program, why }) => Some((unit, program, why)),
            Ok(()) => None,
            Err(other) => panic!("refused for something else: {}", atomos_error::said(&other)),
        }
    };
    assert_eq!(
        shipped("ExecStart=/usr/sbin/daemond", true),
        Some((
            "/usr/lib/systemd/system/daemon.service".to_owned(),
            "/usr/sbin/daemond".to_owned(),
            "which the image does not have"
        ))
    );
    // One the image has, and one the image does not start.
    assert_eq!(shipped("ExecStart=/usr/bin/worker", true), None);
    assert_eq!(shipped("ExecStart=/usr/sbin/daemond", false), None);
}

#[test]
fn a_package_s_service_a_timer_socket_or_path_starts_is_asked_as_well() {
    // Enabled by its trigger alone: the timer's `Unit=`, the socket's
    // `Service=` or service of its name (an instance's template where it
    // accepts), the path unit's of its name.
    let started = |trigger: &str, says: &str, service: &str, line: &str| {
        let mut tree = starting(&[]);
        for (path, text) in [
            (
                format!("/usr/lib/systemd/system/{trigger}"),
                says.to_owned(),
            ),
            (
                format!("/usr/lib/systemd/system/{service}"),
                format!("[Service]\n{line}\n"),
            ),
        ] {
            tree.put(&path, Entry::file(text, 0o644)).expect("shipped");
        }
        tree.put(
            "/etc/systemd/system/x.target.wants",
            Entry::directory(0o755),
        )
        .expect("made");
        tree.link(
            &format!("/etc/systemd/system/x.target.wants/{trigger}"),
            &format!("/usr/lib/systemd/system/{trigger}"),
        )
        .expect("linked");
        match audit::fit_to_ship(&tree) {
            Err(audit::Carries::Unstartable { unit, .. }) => Some(unit),
            Ok(()) => None,
            Err(other) => panic!("refused for something else: {}", atomos_error::said(&other)),
        }
    };
    for (trigger, says, service) in [
        ("tick.timer", "[Timer]\nUnit=work.service\n", "work.service"),
        ("tock.timer", "[Timer]\nOnCalendar=daily\n", "tock.service"),
        ("lone.socket", "[Socket]\nListenStream=1\n", "lone.service"),
        (
            "named.socket",
            "[Socket]\nListenStream=3\nService=served.service\n",
            "served.service",
        ),
        (
            "each.socket",
            "[Socket]\nListenStream=2\nAccept=yes\n",
            "each@.service",
        ),
        ("seen.path", "[Path]\nPathExists=/run/x\n", "seen.service"),
    ] {
        assert_eq!(
            started(trigger, says, service, "ExecStart=/usr/sbin/gone"),
            Some(format!("/usr/lib/systemd/system/{service}")),
            "{trigger}"
        );
        assert_eq!(
            started(trigger, says, service, "ExecStart=/usr/bin/worker"),
            None,
            "{trigger}"
        );
    }
    // A target starts nothing of its own to ask.
    assert_eq!(
        started(
            "x.target",
            "[Unit]\n",
            "x.service",
            "ExecStart=/usr/sbin/gone"
        ),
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
        assert!(
            carries.to_string().contains("/etc/"),
            "{}",
            atomos_error::said(&carries)
        );
    }
}

/// A tree of these unit files and drop-ins, each at its path under the
/// tree's root: a unit written for the machine, or a package's.
fn unit_files(files: &[(&str, &str)]) -> Rootfs {
    let mut tree = Rootfs::new();
    for (path, contents) in files {
        tree.put(path, Entry::file(*contents, 0o644))
            .expect("written");
    }
    tree
}

/// What the rules of who a service runs as say of a tree of `files`: the
/// unit and what it may do, or nothing.
fn what_is_left_behind(files: &[(&str, &str)]) -> Option<(String, String)> {
    match audit::who_the_services_run_as(&unit_files(files)) {
        Ok(()) => None,
        Err(audit::Carries::LeftBehind { unit, what }) => Some((unit, what)),
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

/// Where a unit written for the machine is, and a package's.
const WRITTEN: &str = "/etc/systemd/system";
const SHIPPED: &str = "/usr/lib/systemd/system";

#[test]
fn a_user_of_the_moment_that_may_leave_something_behind_is_refused() {
    let site = format!("{WRITTEN}/site.service");
    let moment =
        |lines: &str| format!("[Unit]\nDescription=x\n\n[Service]\nDynamicUser=yes\n{lines}");
    // A path beside its own directories, however it is said; /dev/zfs, by
    // its path or by its class.
    for (lines, what) in [
        ("ReadWritePaths=/srv/data\n", "may write /srv/data"),
        ("ReadWritePaths=-/srv/data\n", "may write /srv/data"),
        (
            "ReadWritePaths=\"/srv/my data\"\n",
            "may write /srv/my data",
        ),
        ("ReadWritePaths='/srv/my data'\n", "may write /srv/my data"),
        ("ReadWritePaths=/srv/my\\ data\n", "may write /srv/my data"),
        (
            "StateDirectory=site\nReadWritePaths=/var/lib/site  /srv\n",
            "may write /srv,",
        ),
        (
            "ReadWritePaths=/var/lib/other\n",
            "may write /var/lib/other",
        ),
        (
            "StateDirectory=site\nReadWritePaths=/var/lib/sites\n",
            "may write /var/lib/sites",
        ),
        (
            "ReadWritePaths=/var/lib/site \\\n  /srv\n",
            "may write /var/lib/site",
        ),
        ("BindPaths=/srv:/data\n", "may write /srv"),
        ("DeviceAllow=/dev/zfs rw\n", "may open /dev/zfs"),
        ("DeviceAllow=char-misc rw\n", "may open /dev/zfs"),
    ] {
        let refused =
            what_is_left_behind(&[(&site, &moment(lines))]).unwrap_or_else(|| panic!("{lines}"));
        assert_eq!(refused.0, site, "{lines}");
        assert!(refused.1.starts_with(what), "{lines}: {}", refused.1);
    }
    // A package's unit, and one a drop-in of the machine's -- the unit's
    // own, its prefix's, or every service's -- makes a user of the moment.
    let packaged = format!("{SHIPPED}/thing-worker.service");
    let plain = "[Service]\nExecStart=/usr/bin/true\nReadWritePaths=/srv\n";
    assert!(what_is_left_behind(&[(&packaged, &moment("ReadWritePaths=/srv\n"))]).is_some());
    for drop_in in [
        "thing-worker.service.d/a.conf",
        "thing-.service.d/a.conf",
        "service.d/a.conf",
    ] {
        let refused = what_is_left_behind(&[
            (&packaged, plain),
            (
                &format!("{WRITTEN}/{drop_in}"),
                "[Service]\nDynamicUser=yes\n",
            ),
        ]);
        assert_eq!(
            refused,
            Some((
                packaged.clone(),
                "may write /srv, beside its own directories".to_owned()
            )),
            "{drop_in}"
        );
    }
    let said =
        audit::who_the_services_run_as(&unit_files(&[(&site, &moment("ReadWritePaths=/srv\n"))]))
            .expect_err("refused")
            .to_string();
    assert!(said.contains("X-AtomosLeavesNothing="), "{said}");
    assert!(said.contains("the next such service it starts"), "{said}");
}

#[test]
fn a_user_of_the_moment_that_leaves_nothing_behind_is_let_through() {
    let site = format!("{WRITTEN}/site.service");
    for lines in [
        // Its own directories, and what is below them.
        "StateDirectory=site\nReadWritePaths=/var/lib/site /var/lib/site/x -/var/lib/private/site\n",
        "CacheDirectory=site\nLogsDirectory=site:link\nReadWritePaths=/var/cache/site /var/log/site\n",
        "RuntimeDirectory=site\nReadWritePaths=/run/site\n",
        // What says why it makes nothing that outlasts it.
        "X-AtomosLeavesNothing=it takes snapshots\nDeviceAllow=/dev/zfs rw\nReadWritePaths=/srv\n",
        // Taken back, by an empty assignment.
        "ReadWritePaths=/srv\nReadWritePaths=\nDeviceAllow=/dev/zfs rw\nDeviceAllow=\n",
        // No user of the moment after all: root, in a PID namespace of its
        // own.
        "DynamicUser=no\nPrivatePIDs=yes\nReadWritePaths=/srv\n",
        // Not in the service's section, and a comment.
        "# ReadWritePaths=/srv\n[Install]\nReadWritePaths=/srv\n",
    ] {
        let unit = format!("[Service]\nDynamicUser=yes\n{lines}");
        assert_eq!(what_is_left_behind(&[(&site, &unit)]), None, "{lines}");
    }
    // An account of its own owns what it leaves.
    assert_eq!(
        what_is_left_behind(&[(&site, "[Service]\nUser=site\nReadWritePaths=/srv\n")]),
        None
    );
    // The machine's unit of a name decides it, over a package's; a link
    // there -- the unit masked -- is read by nobody.
    let packaged = format!("{SHIPPED}/site.service");
    let leaving = "[Service]\nDynamicUser=yes\nReadWritePaths=/srv\n";
    assert_eq!(
        what_is_left_behind(&[(&packaged, leaving), (&site, "[Service]\nUser=site\n")]),
        None
    );
    // What is no drop-in -- another file's name, a directory's below -- is
    // not read.
    assert_eq!(
        what_is_left_behind(&[
            (&packaged, "[Service]\nExecStart=/usr/bin/true\n"),
            (&format!("{WRITTEN}/site.service.d/a.conf.off"), leaving),
            (&format!("{WRITTEN}/site.service.d/older/a.conf"), leaving),
        ]),
        None
    );
    let mut masked = unit_files(&[(&packaged, leaving)]);
    masked.link(&site, "/dev/null").expect("masked");
    assert!(audit::who_the_services_run_as(&masked).is_ok());
    // And a drop-in of the machine's over a package's of the same name.
    assert_eq!(
        what_is_left_behind(&[
            (&packaged, "[Service]\nExecStart=/usr/bin/true\n"),
            (&format!("{SHIPPED}/site.service.d/a.conf"), leaving),
            (
                &format!("{WRITTEN}/site.service.d/a.conf"),
                "[Service]\nUser=site\n"
            ),
        ]),
        None
    );
}

#[test]
fn a_unit_of_roots_that_may_reach_the_keyring_it_is_given_by_is_refused() {
    // The keyring takes a process of root's in the unit for systemd setting
    // its credentials up: the unit's own program may not be one that can
    // ask it.
    let unit = format!("{WRITTEN}/atomos-pool-key-data.service");
    let given = |lines: &str| {
        audit::who_the_services_run_as(&unit_files(&[(
            &unit,
            &format!(
                "[Service]\nPrivatePIDs=yes\nLoadCredential=key:/run/atomos-keyring/give\n{lines}"
            ),
        )]))
    };
    for lines in [
        "",
        "RestrictAddressFamilies=AF_UNIX\n",
        "RestrictAddressFamilies=AF_INET AF_INET6\nRestrictAddressFamilies=AF_UNIX\n",
        "RestrictAddressFamilies=~AF_INET\n",
        "RestrictAddressFamilies=none\nRestrictAddressFamilies=\n",
        "RestrictAddressFamilies=~AF_INET\nRestrictAddressFamilies=AF_UNIX\n",
        // Emptied, the list is of whatever the next assignment says.
        "RestrictAddressFamilies=AF_UNIX\nRestrictAddressFamilies=~AF_UNIX\n\
         RestrictAddressFamilies=~AF_INET\n",
        "User=root\nRestrictAddressFamilies=AF_UNIX\n",
        "User=0\nDynamicUser=no\n",
    ] {
        let Err(audit::Carries::RootAsksTheKeyring {
            unit: named,
            credential,
            socket,
        }) = given(lines)
        else {
            panic!("{lines}: refused");
        };
        assert_eq!(
            (named.as_str(), credential.as_str(), socket),
            (unit.as_str(), "key", "/run/atomos-keyring/give"),
            "{lines}"
        );
    }
    let said = given("").expect_err("refused").to_string();
    assert!(said.contains("RestrictAddressFamilies=none"), "{said}");
    // No socket of the family, or not root.
    for lines in [
        "RestrictAddressFamilies=none\n",
        "RestrictAddressFamilies=AF_INET\n",
        "RestrictAddressFamilies=~AF_UNIX\n",
        "RestrictAddressFamilies=AF_UNIX AF_INET\nRestrictAddressFamilies=~AF_UNIX\n",
        "RestrictAddressFamilies=~AF_UNIX AF_INET\nRestrictAddressFamilies=AF_INET\n",
        "User=atomos-restore\n",
        "DynamicUser=yes\n",
    ] {
        assert!(given(lines).is_ok(), "{lines}");
    }
    // The early keyring's socket is the keyring's too; a credential from
    // anywhere else is no keyring's.
    let early = unit_files(&[(
        &unit,
        "[Service]\nLoadCredentialEncrypted=key:/run/atomos-early/give\n",
    )]);
    assert!(matches!(
        audit::who_the_services_run_as(&early),
        Err(audit::Carries::RootAsksTheKeyring {
            socket: "/run/atomos-early/give",
            ..
        })
    ));
    let elsewhere = unit_files(&[(
        &unit,
        "[Service]\nPrivatePIDs=yes\nLoadCredential=key:/etc/atomos/key\n",
    )]);
    assert!(audit::who_the_services_run_as(&elsewhere).is_ok());
}

/// Verifies: STD-SEC-77. Requirement: a unit that loads a credential from
/// a keyring starts after the keyring's unit, so the credential is
/// there when it is asked for (decision 0033). Technique: partition --
/// by the giver (the keyring, the early unlock, a file), by the setting
/// (`LoadCredential=`, `LoadCredentialEncrypted=`), by where `After=` is
/// said (the unit, a drop-in, nowhere, the wrong giver) and by the unit
/// (a machine's, a template, a package's). Oracle: systemd's own reading
/// -- `After=` is a list every section of the unit and its drop-ins add
/// to, and a template is read as each of its instances will be.
#[test]
fn a_unit_given_a_credential_by_a_keyring_is_ordered_after_it() {
    let keyring = "/run/atomos-keyring/give";
    let early = "/run/atomos-early/give";
    let ordered =
        |files: &[(&str, &str)]| audit::every_credential_after_its_giver(&unit_files(files));
    let site = format!("{WRITTEN}/site.service");
    let template = format!("{WRITTEN}/site-receive@.service");
    let packaged = format!("{SHIPPED}/chrony.service");
    let drop_in = format!("{SHIPPED}/chrony.service.d/50-key.conf");
    for files in [
        vec![(
            site.as_str(),
            format!(
                "[Unit]\nAfter=atomos-keyring.service\n[Service]\nLoadCredential=key:{keyring}\n"
            ),
        )],
        vec![(
            site.as_str(),
            format!(
                "[Unit]\nAfter=network.target atomos-early-unlock.service\n\
                 [Service]\nLoadCredentialEncrypted=key:{early}\n"
            ),
        )],
        vec![(
            site.as_str(),
            "[Service]\nLoadCredential=key:/etc/atomos/key\n".to_owned(),
        )],
        vec![
            (
                packaged.as_str(),
                "[Unit]\nAfter=network.target\n[Service]\nExecStart=/usr/sbin/chronyd\n".to_owned(),
            ),
            (
                drop_in.as_str(),
                format!(
                    "[Unit]\nAfter=atomos-keyring.service\n\
                     [Service]\nLoadCredential=nts.key:{keyring}\n"
                ),
            ),
        ],
    ] {
        let files: Vec<(&str, &str)> = files
            .iter()
            .map(|(path, contents)| (*path, contents.as_str()))
            .collect();
        assert!(ordered(&files).is_ok(), "{files:?}");
    }
    for (path, contents, giver, socket) in [
        (
            site.as_str(),
            format!("[Service]\nLoadCredential=key:{keyring}\n"),
            "atomos-keyring.service",
            keyring,
        ),
        (
            site.as_str(),
            format!(
                "[Unit]\nAfter=atomos-keyring.service\n\
                     [Service]\nLoadCredentialEncrypted=key:{early}\n"
            ),
            "atomos-early-unlock.service",
            early,
        ),
        (
            template.as_str(),
            format!("[Unit]\nAfter=network.target\n[Service]\nLoadCredential=key:{keyring}\n"),
            "atomos-keyring.service",
            keyring,
        ),
        // `After=` said in the wrong section is not said.
        (
            packaged.as_str(),
            format!("[Service]\nAfter=atomos-keyring.service\nLoadCredential=key:{keyring}\n"),
            "atomos-keyring.service",
            keyring,
        ),
    ] {
        let Err(audit::Carries::Unordered {
            unit,
            credential,
            socket: from,
            giver: named,
        }) = ordered(&[(path, contents.as_str())])
        else {
            panic!("{contents}: let through");
        };
        assert_eq!(
            (unit.as_str(), credential.as_str(), from, named),
            (path, "key", socket, giver),
            "{contents}"
        );
    }
}

/// Verifies: STD-SEC-77. Technique: one case through the whole audit.
/// Oracle: the refusal's own sentence names the line that ends it, and
/// the finished image is asked the rule as a module's test asks it.
#[test]
fn a_build_refuses_a_unit_given_a_credential_before_its_keyring_and_says_what_orders_it() {
    let keyring = "/run/atomos-keyring/give";
    let template = format!("{WRITTEN}/site-receive@.service");
    let unordered = unit_files(&[(
        template.as_str(),
        &format!("[Service]\nUser=site\nLoadCredential=key:{keyring}\n"),
    )]);
    let said = audit::every_credential_after_its_giver(&unordered)
        .expect_err("refused")
        .to_string();
    assert!(said.contains("After=atomos-keyring.service"), "{said}");
    assert!(matches!(
        audit::fit_to_ship(&unordered),
        Err(audit::Carries::Unordered { .. })
    ));
}

#[test]
fn a_unit_that_keeps_the_baseline_sees_its_own_processes_alone_or_says_why() {
    // The updater's hardware unit lifted ProcSubset ungranted, and the one
    // test that held "one unit lifts it" saw no unit the engine writes
    // (the review of 2026-12-17, H4): the audit holds every unit of every
    // image.
    let unit = format!("{WRITTEN}/atomos-update-hardware.service");
    let said = |lines: &str| {
        audit::who_the_services_run_as(&unit_files(&[(
            &unit,
            &format!(
                "[Unit]\nDescription=x\n\n[Service]\nPrivatePIDs=yes\nNoNewPrivileges=yes\n\
                 {lines}"
            ),
        )]))
    };
    for lines in [
        "",
        "ProcSubset=all\n",
        "ProcSubset=pid\nProcSubset=all\n",
        "X-AtomosWholeProc=  \n",
        "[Install]\nProcSubset=pid\n",
    ] {
        let Err(audit::Carries::WholeProc { unit: named }) = said(lines) else {
            panic!("{lines}: refused");
        };
        assert_eq!(named, unit, "{lines}");
    }
    let refused = said("").expect_err("refused").to_string();
    assert!(refused.contains("X-AtomosWholeProc="), "{refused}");
    assert!(refused.contains("CPUID"), "{refused}");
    for lines in [
        "ProcSubset=pid\n",
        "X-AtomosWholeProc=a granted exception of CONTRIBUTING §15\n",
    ] {
        assert!(said(lines).is_ok(), "{lines}");
    }
    // A unit outside the baseline, and a package's, are their own.
    let outside = format!("{WRITTEN}/atomos-testd.service");
    assert!(
        audit::who_the_services_run_as(&unit_files(&[(
            &outside,
            "[Service]\nPrivatePIDs=yes\nNoNewPrivileges=no\n"
        )]))
        .is_ok()
    );
    let packaged = format!("{SHIPPED}/systemd-journald.service");
    assert!(
        audit::who_the_services_run_as(&unit_files(&[(
            &packaged,
            "[Service]\nNoNewPrivileges=yes\n"
        )]))
        .is_ok()
    );
}

#[test]
fn a_unit_of_roots_written_for_the_machine_runs_in_a_pid_namespace_of_its_own() {
    // kill(-1) from root reaches every process of root's: the keyring, and
    // PID 1, which reboots on SIGINT.
    let unit = format!("{WRITTEN}/atomos-pool-import-data.service");
    let said = |lines: &str| {
        audit::who_the_services_run_as(&unit_files(&[(
            &unit,
            &format!("[Unit]\nDescription=x\n\n[Service]\nRestrictAddressFamilies=none\n{lines}"),
        )]))
    };
    for lines in [
        "",
        "PrivatePIDs=no\n",
        "User=root\n",
        "User=0\nDynamicUser=no\n",
        // Taken back by a later assignment.
        "PrivatePIDs=yes\nPrivatePIDs=no\n",
        // A declaration that says nothing is none.
        "X-AtomosMachinePIDs=\n",
        "X-AtomosMachinePIDs=   \n",
        // Not in the service's section.
        "[Install]\nPrivatePIDs=yes\n",
    ] {
        let Err(audit::Carries::RootSharesProcesses { unit: named }) = said(lines) else {
            panic!("{lines}: refused");
        };
        assert_eq!(named, unit, "{lines}");
    }
    let refused = said("").expect_err("refused").to_string();
    assert!(refused.contains("PrivatePIDs=yes"), "{refused}");
    assert!(refused.contains("X-AtomosMachinePIDs="), "{refused}");
    assert!(refused.contains("PID 1"), "{refused}");
    // Its own namespace, in any of the ways systemd reads yes; a reason it
    // needs the machine's; or no root at all.
    for lines in [
        "PrivatePIDs=yes\n",
        "PrivatePIDs=true\n",
        "PrivatePIDs=1\n",
        "PrivatePIDs=no\nPrivatePIDs=on\n",
        "X-AtomosMachinePIDs=it reads who asks it from /proc/<pid>\n",
        "DynamicUser=yes\n",
        "User=atomos-restore\n",
    ] {
        assert!(said(lines).is_ok(), "{lines}");
    }
    // And a drop-in of the machine's over the unit counts as systemd reads
    // it: given, and taken.
    let over = |drop_in: &str| {
        audit::who_the_services_run_as(&unit_files(&[
            (&unit, "[Service]\nRestrictAddressFamilies=none\n"),
            (&format!("{unit}.d/50-x.conf"), drop_in),
        ]))
    };
    assert!(over("[Service]\nPrivatePIDs=yes\n").is_ok());
    let pidded = format!("{WRITTEN}/b.service");
    assert!(matches!(
        audit::who_the_services_run_as(&unit_files(&[
            (&pidded, "[Service]\nPrivatePIDs=yes\n"),
            (
                &format!("{pidded}.d/50-x.conf"),
                "[Service]\nPrivatePIDs=no\n"
            ),
        ])),
        Err(audit::Carries::RootSharesProcesses { .. })
    ));
    // A package's unit is the package's: Debian runs its own as root.
    let packaged = format!("{SHIPPED}/systemd-journald.service");
    assert!(
        audit::who_the_services_run_as(&unit_files(&[(
            &packaged,
            "[Service]\nExecStart=/usr/lib/systemd/systemd-journald\n"
        )]))
        .is_ok()
    );
    // The rule runs as part of the audit of the whole tree.
    assert!(matches!(
        audit::fit_to_ship(&unit_files(&[(&unit, "[Service]\nExecStart=\n")])),
        Err(audit::Carries::RootSharesProcesses { .. })
    ));
}

/// Requirement: a stop reaches the service it stops -- no halt or shutdown
/// waits for a unit whose program its signal cannot end (measurement 0358:
/// the minimum's wait for the clock held every halt during its run, for 90
/// or 120 s). Technique: equivalence partitioning over the signal
/// (`SIGKILL` by each of its names, `SIGTERM` said and unsaid, another,
/// one taken back by another or by an empty assignment, one outside the
/// service's section), the declaration (said, empty, blank) and the writer
/// (the machine's, a package's); the namespace and a drop-in in the next
/// test. Oracle:
/// `pid_namespaces(7)` -- from outside, the first process of a PID namespace
/// is given no signal it has no handler for but `SIGKILL` and `SIGSTOP` --
/// and systemd.kill(5): `SIGTERM` where `KillSignal=` says nothing.
#[test]
fn a_unit_in_a_pid_namespace_of_its_own_is_stopped_by_a_signal_that_reaches_it() {
    let unit = format!("{WRITTEN}/atomos-update-floor.service");
    let stopped = |lines: &str| {
        audit::every_stop_reaches_its_service(&unit_files(&[(
            &unit,
            &format!("[Service]\nPrivatePIDs=yes\n{lines}"),
        )]))
    };
    for lines in [
        "KillSignal=SIGKILL\n",
        "KillSignal=KILL\n",
        "KillSignal= 9 \n",
        "KillSignal=SIGTERM\nKillSignal=SIGKILL\n",
        // A program that answers SIGTERM, which says why.
        "X-AtomosStopAnswered=it holds a stop off while it writes\n",
        "TimeoutStopSec=5s\nX-AtomosStopAnswered=a browser ends at SIGTERM\n",
    ] {
        assert!(stopped(lines).is_ok(), "{lines}");
    }
    for (lines, signal) in [
        ("", "SIGTERM"),
        ("KillSignal=SIGTERM\n", "SIGTERM"),
        ("KillSignal=SIGINT\n", "SIGINT"),
        // Taken back by a later assignment.
        ("KillSignal=SIGKILL\nKillSignal=SIGTERM\n", "SIGTERM"),
        // An empty assignment resets it to systemd's own.
        ("KillSignal=SIGKILL\nKillSignal=\n", "SIGTERM"),
        // A bound is no answer: the stop still waits for it.
        ("TimeoutStopSec=5s\n", "SIGTERM"),
        // A declaration that says nothing is none.
        ("X-AtomosStopAnswered=\n", "SIGTERM"),
        ("X-AtomosStopAnswered=   \n", "SIGTERM"),
        // Not in the service's section.
        ("[Install]\nKillSignal=SIGKILL\n", "SIGTERM"),
    ] {
        let Err(audit::Carries::StopUnreached {
            unit: named,
            signal: said,
        }) = stopped(lines)
        else {
            panic!("{lines}: refused");
        };
        assert_eq!(
            (named.as_str(), said.as_str()),
            (unit.as_str(), signal),
            "{lines}"
        );
    }
    // The refusal says what to do.
    let said = stopped("").expect_err("refused").to_string();
    for words in [
        "PrivatePIDs=yes",
        "pid_namespaces(7)",
        "is stopped by SIGTERM",
        "measurement 0358",
        "KillSignal=SIGKILL",
        "X-AtomosStopAnswered=",
    ] {
        assert!(said.contains(words), "{words}: {said}");
    }
    // Of any writer's: a package's unit too, and the rule runs as part of
    // the audit of the whole tree.
    let packaged = unit_files(&[(
        &format!("{SHIPPED}/packaged.service"),
        "[Service]\nPrivatePIDs=yes\nDynamicUser=yes\n",
    )]);
    assert!(matches!(
        audit::fit_to_ship(&packaged),
        Err(audit::Carries::StopUnreached { .. })
    ));
}

/// Requirement: a stop reaches the service it stops, whatever file says
/// how. Technique: equivalence partitioning over where the namespace and
/// the signal are said (the unit, a drop-in over it, the drop-in taking
/// back the unit's). Oracle: systemd.unit(5) -- a drop-in's assignment
/// comes after the unit's, and an empty one resets it.
#[test]
fn a_drop_in_has_the_last_word_on_how_a_unit_in_its_own_pid_namespace_is_stopped() {
    let unit = format!("{WRITTEN}/atomos-update-floor.service");
    let dropped_in = format!("{unit}.d/50-x.conf");
    let with = |unit_says: &str, drop_in_says: &str| {
        audit::every_stop_reaches_its_service(&unit_files(&[
            (unit.as_str(), unit_says),
            (dropped_in.as_str(), drop_in_says),
        ]))
    };
    for (unit_says, drop_in_says) in [
        // In the machine's PID namespace a SIGTERM reaches what has no
        // handler for it: its own, or the drop-in's taking the unit's back.
        ("[Service]\nExecStart=/bin/true\n", "[Service]\n"),
        (
            "[Service]\nPrivatePIDs=yes\n",
            "[Service]\nPrivatePIDs=no\n",
        ),
        // The signal said by the drop-in.
        (
            "[Service]\nPrivatePIDs=yes\n",
            "[Service]\nKillSignal=SIGKILL\n",
        ),
    ] {
        assert!(with(unit_says, drop_in_says).is_ok(), "{drop_in_says}");
    }
    // The unit's SIGKILL reset by the drop-in's empty assignment.
    assert!(matches!(
        with(
            "[Service]\nPrivatePIDs=yes\nKillSignal=SIGKILL\n",
            "[Service]\nKillSignal=\n"
        ),
        Err(audit::Carries::StopUnreached { .. })
    ));
}

#[test]
fn the_finished_image_is_asked_who_its_services_run_as() {
    // The rules run as part of the audit of the whole tree.
    let image = unit_files(&[(
        &format!("{WRITTEN}/site.service"),
        "[Service]\nDynamicUser=yes\nReadWritePaths=/srv\n",
    )]);
    assert!(matches!(
        audit::fit_to_ship(&image),
        Err(audit::Carries::LeftBehind { .. })
    ));
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Whatever a unit file and a drop-in over it say -- a package's are
    /// read as they come -- the rules of who a service runs as answer, and
    /// never panic; and a unit that says why it leaves nothing behind is
    /// never one that leaves something behind.
    #[test]
    fn any_unit_is_read_and_a_declaration_always_holds(
        unit in "(\\PC|\n|\\\\|=|\\[Service\\]|DynamicUser=yes|ReadWritePaths=|DeviceAllow=/dev/zfs){0,40}",
        drop_in in "(\\PC|\n|\\\\|=|\\[Service\\]|RestrictAddressFamilies=~?|LoadCredential=k:/run/atomos-keyring/give){0,40}",
    ) {
        let unit_path = format!("{WRITTEN}/a-b.service");
        let drop_in_path = format!("{SHIPPED}/a-.service.d/x.conf");
        let _ = audit::who_the_services_run_as(&unit_files(&[
            (&unit_path, &unit),
            (&drop_in_path, &drop_in),
        ]));
        let declared = format!("{unit}\n\n[Service]\nX-AtomosLeavesNothing=it makes nothing\n");
        let said = audit::who_the_services_run_as(&unit_files(&[(&unit_path, &declared)]));
        proptest::prop_assert!(
            !matches!(said, Err(audit::Carries::LeftBehind { .. })),
            "{said:?}"
        );
    }
}

#[test]
fn a_state_directory_the_state_model_does_not_know_is_refused() {
    // Decision 0094: the writable layer is memory, so a place a service
    // keeps state in that the model does not know is forgotten at every
    // start while the service believes it kept.
    let unit = format!("{SHIPPED}/keeper.service");
    let said = |lines: &str| {
        audit::fit_to_ship(&unit_files(&[(
            &unit,
            &format!("[Service]\nUser=keeper\n{lines}"),
        )]))
    };
    for lines in [
        "StateDirectory=keeper\n",
        "StateDirectory=kea keeper\n",
        "StateDirectory=kea\nStateDirectory=keeper:kept\n",
        // A reset forgets what was before it, not what is after.
        "StateDirectory=keeper\nStateDirectory=\nStateDirectory=atomos-update-floor\n",
    ] {
        let Err(audit::Carries::Unclassified {
            unit: named,
            directory,
        }) = said(lines)
        else {
            panic!("{lines}: not refused");
        };
        assert_eq!(named, unit, "{lines}");
        assert!(
            ["keeper", "keeper:kept", "atomos-update-floor"].contains(&directory.as_str()),
            "{lines}: {directory}"
        );
    }
    let refused = said("StateDirectory=keeper\n")
        .expect_err("refused")
        .to_string();
    assert!(refused.contains("/var/lib/keeper"), "{refused}");
    assert!(refused.contains("decision 0094"), "{refused}");
    // Kept on the pool, kept nowhere with why, a dataset of its own, or
    // none at all; and one taken back by a drop-in counts as taken.
    for lines in [
        "",
        "StateDirectory=kea\n",
        "StateDirectory=colord atomos-feeds\n",
        "StateDirectory=systemd/backlight\n",
        "StateDirectory=postgresql\n",
        "StateDirectory=atomos-lease-names:names\n",
        "StateDirectory=keeper\nStateDirectory=\n",
        // A service the operator declares: its own directory, beside its
        // own unit, a gap the model names.
        "StateDirectory=keeper\nX-AtomosOperatorService=keeper\n",
    ] {
        assert!(said(lines).is_ok(), "{lines}");
    }
    // The mark of another name, or another directory than its own: refused.
    for lines in [
        "StateDirectory=keeper\nX-AtomosOperatorService=other\n",
        "StateDirectory=other\nX-AtomosOperatorService=other\n",
    ] {
        assert!(
            matches!(said(lines), Err(audit::Carries::Unclassified { .. })),
            "{lines}"
        );
    }
    assert!(
        audit::fit_to_ship(&unit_files(&[
            (&unit, "[Service]\nUser=keeper\nStateDirectory=keeper\n"),
            (
                &format!("{unit}.d/50-x.conf"),
                "[Service]\nStateDirectory=\n"
            ),
        ]))
        .is_ok()
    );
}

#[test]
fn the_unit_of_a_kept_place_keeps_it_as_the_state_model_writes_it() {
    // Decision 0094, and the review of 2026-12-16, finding 9: the place's
    // dataset is made and claimed with the owner and mode the model writes,
    // which each network's own Kea says (decision 0086); a unit that says
    // otherwise is caught at the build.
    let unit = "/etc/systemd/system/atomos-kea@lan.service".to_owned();
    let said = |lines: &str| {
        audit::fit_to_ship(&unit_files(&[
            (
                "/etc/passwd",
                "root:x:0:0::/root:/bin/sh\n_kea:x:101:104::/var/lib/kea:/usr/sbin/nologin\n",
            ),
            ("/etc/group", "root:x:0:\n_kea:x:104:\n"),
            // An own unit of root's runs in a PID namespace of its own
            // (§12b), stopped by the signal that reaches it there: said, so
            // that the keeper alone is judged.
            (
                &unit,
                &format!("[Service]\nPrivatePIDs=yes\nKillSignal=SIGKILL\n{lines}"),
            ),
        ]))
    };
    // As atomos's own: the user's own group, the mode of its own.
    for lines in [
        "User=_kea\nStateDirectory=kea\nStateDirectoryMode=0750\n",
        "User=_kea\nGroup=_kea\nStateDirectory=kea:leases\nStateDirectoryMode=750\n",
    ] {
        assert!(
            said(lines).is_ok(),
            "{lines}: {}",
            atomos_error::said(&said(lines).expect_err("refused"))
        );
    }
    for (lines, found) in [
        (
            "User=_kea\nStateDirectory=kea\n",
            "User=_kea, its group _kea, StateDirectoryMode=0755",
        ),
        (
            "User=_kea\nGroup=root\nStateDirectory=kea\nStateDirectoryMode=0750\n",
            "User=_kea, its group root, StateDirectoryMode=0750",
        ),
        (
            "StateDirectory=kea\nStateDirectoryMode=0750\n",
            "User=root, its group root, StateDirectoryMode=0750",
        ),
        (
            "User=_kea\nStateDirectoryMode=0750\n",
            "no StateDirectory= of it, User=_kea, its group _kea, StateDirectoryMode=0750",
        ),
        (
            "User=nobody\nStateDirectory=kea\nStateDirectoryMode=0750\n",
            "User=nobody, its group , StateDirectoryMode=0750",
        ),
    ] {
        let Err(refused @ audit::Carries::Unkept { .. }) = said(lines) else {
            panic!("{lines}: not refused as unkept");
        };
        let audit::Carries::Unkept {
            unit: named,
            place,
            found: was,
            written,
        } = &refused
        else {
            unreachable!("matched above");
        };
        assert_eq!(named, &unit);
        assert_eq!(*place, "/var/lib/kea");
        assert_eq!(was, found, "{lines}");
        assert_eq!(written, "_kea:_kea 0750");
        assert!(refused.to_string().contains("decision 0094"), "{refused}");
    }
}

/// What the rule of the kiosk's login says of a tree of `files`: the kiosk's
/// unit and the other session's, or nothing.
fn beside_the_kiosk(files: &[(&str, &str)]) -> Option<(String, String)> {
    match audit::the_kiosk_logs_in_alone(&unit_files(files)) {
        Ok(()) => None,
        Err(audit::Carries::KioskBeside { kiosk, other }) => Some((kiosk, other)),
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

#[test]
fn the_kiosk_s_login_is_refused_beside_any_other_session_on_a_console() {
    // The owner, 2026-12-22: a machine with a session for people never
    // carries the kiosk's autologin. Whoever wrote the other unit -- the
    // desktop module, a package -- and whatever its console.
    let kiosk = format!("{WRITTEN}/atomos-kiosk.service");
    let session = |pam: &str, tty: &str| {
        format!(
            "[Unit]\nDescription=x\n\n[Service]\nUser={pam}\nPAMName={pam}\nTTYPath=/dev/{tty}\n"
        )
    };
    let the_kiosk = session("atomos-kiosk", "tty1");
    for (other, contents) in [
        (
            format!("{WRITTEN}/atomos-desktop.service"),
            session("atomos-desktop", "tty1"),
        ),
        (
            format!("{SHIPPED}/greeter.service"),
            session("greeter", "tty7"),
        ),
    ] {
        assert_eq!(
            beside_the_kiosk(&[(&kiosk, &the_kiosk), (&other, &contents)]),
            Some((kiosk.clone(), other.clone())),
            "{other}"
        );
        // The control: the same session's unit with no kiosk beside it.
        assert_eq!(beside_the_kiosk(&[(&other, &contents)]), None, "{other}");
    }
    // The kiosk alone; beside the account's own service manager, a session
    // of PAM's on no console; beside a getty, on a console with no session
    // of PAM's own; and beside a unit whose drop-in empties its PAM service.
    let manager = format!("{SHIPPED}/user@.service");
    let getty = format!("{SHIPPED}/getty@.service");
    let emptied = format!("{WRITTEN}/other.service");
    let emptied_drop_in = format!("{WRITTEN}/other.service.d/50-none.conf");
    assert_eq!(beside_the_kiosk(&[(&kiosk, &the_kiosk)]), None);
    assert_eq!(
        beside_the_kiosk(&[
            (&kiosk, &the_kiosk),
            (&manager, "[Service]\nPAMName=systemd-user\n"),
            (&getty, "[Service]\nTTYPath=/dev/%I\n"),
            (&emptied, &session("other", "tty2")),
            (&emptied_drop_in, "[Service]\nPAMName=\n"),
        ]),
        None
    );
    // And the whole audit says it, with what to do.
    let Err(carries) = audit::fit_to_ship(&unit_files(&[
        (&kiosk, &the_kiosk),
        (
            &format!("{WRITTEN}/atomos-desktop.service"),
            &session("atomos-desktop", "tty1"),
        ),
    ])) else {
        panic!("a kiosk beside a desktop's session");
    };
    let said = carries.to_string();
    assert!(
        said.contains("a machine with a session for people never carries the kiosk's")
            && said.contains("keep `kiosk` for a machine that shows one thing"),
        "{said}"
    );
}

#[test]
fn the_unit_of_a_place_it_never_waits_for_reaches_it_by_a_path_it_may_write() {
    // Decision 0094, amended for the clock's saved time (decision 0207):
    // the synchronising unit reaches its place by `ReadWritePaths=-` and no
    // `StateDirectory=`, so that it never waits for the place's mount --
    // and names it so, as its account.
    let unit = "/etc/systemd/system/atomos-time.service".to_owned();
    let said = |lines: &str| {
        audit::fit_to_ship(&unit_files(&[
            (
                "/etc/passwd",
                "root:x:0:0::/root:/bin/sh\natomos-time:x:150:150::/nonexistent:/usr/sbin/nologin\n",
            ),
            ("/etc/group", "root:x:0:\natomos-time:x:150:\n"),
            (&unit, &format!("[Service]\n{lines}")),
        ]))
    };
    let kept = "User=atomos-time\nGroup=atomos-time\nReadWritePaths=-/var/lib/systemd/timesync\n";
    assert!(
        said(kept).is_ok(),
        "{}",
        atomos_error::said(&said(kept).expect_err("refused"))
    );
    for (lines, found) in [
        (
            "User=atomos-time\nReadWritePaths=/var/lib/systemd/timesync\n",
            "no ReadWritePaths=- of it beside no StateDirectory= of it, User=atomos-time, its \
             group atomos-time, StateDirectoryMode=0755",
        ),
        (
            "User=atomos-time\nReadWritePaths=-/var/lib/systemd/timesync\n\
             StateDirectory=systemd/timesync\n",
            "no ReadWritePaths=- of it beside no StateDirectory= of it, User=atomos-time, its \
             group atomos-time, StateDirectoryMode=0755",
        ),
        // Root's, in a namespace of processes of its own, as a unit of
        // root's the image writes has to be.
        (
            "PrivatePIDs=yes\nReadWritePaths=-/var/lib/systemd/timesync\n",
            "User=root, its group root, StateDirectoryMode=0755",
        ),
    ] {
        let Err(audit::Carries::Unkept {
            unit: named,
            place,
            found: was,
            written,
        }) = said(lines)
        else {
            panic!("{lines}: not refused as unkept");
        };
        assert_eq!(named, unit);
        assert_eq!(place, "/var/lib/systemd/timesync");
        assert_eq!(was, found, "{lines}");
        assert_eq!(written, "atomos-time:atomos-time 0755");
    }
}

/// What the rule of the journal says of a tree of `files`, which no
/// package ships: the unit, the stream and where it leads, or nothing.
fn unlogged(files: &[(&str, &str)]) -> Option<(String, &'static str, Unread)> {
    match audit::every_service_logs_to_the_journal(&unit_files(files), &audit::Asked::default()) {
        Ok(told) => {
            assert_eq!(told, [], "a unit no package ships is atomos's own");
            None
        }
        Err(audit::Carries::Unlogged {
            unit, stream, lead, ..
        }) => Some((unit, stream, lead)),
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

/// A service unit whose `[Service]` section holds `lines`.
fn service(lines: &str) -> String {
    format!("[Unit]\nDescription=x\n\n[Service]\nExecStart=/usr/bin/true\n{lines}")
}

/// The machine's unit every case of the rule of the journal is about.
fn site_unit() -> String {
    format!("{WRITTEN}/site.service")
}

/// What the rule of the journal says of `site.service`, written for the
/// machine with `lines` in its `[Service]` section, beside `files`.
fn site_with(lines: &str, files: &[(&str, &str)]) -> Option<(String, &'static str, Unread)> {
    let (site, unit) = (site_unit(), service(lines));
    let mut tree = vec![(site.as_str(), unit.as_str())];
    tree.extend(files.iter().copied());
    unlogged(&tree)
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04 (CONTRIBUTING section 12d:
/// everything an atomos machine runs logs to the journal). Requirement: a
/// service whose two streams reach the journal, or are the stream its
/// input is, is let through. Technique: partition -- by where each stream
/// is said to lead (the journal's six names, a terminal, a connection, a
/// file), by where it is unsaid or `inherit` and by the input (nothing, a
/// unit's text, a file, a terminal of each of its three names, a socket, a
/// named descriptor), with the boundary of a file's path that is relative
/// once its specifiers are resolved, or holds one systemd does not know.
/// Oracle: systemd.exec(5) and systemd's `service_fix_stdio` -- an output
/// that is unsaid or `inherit` beside an input that is no stream both ways
/// is `DefaultStandardOutput=` (`journal`); beside a terminal or a
/// connection it is that stream; errors that inherit lead where the output
/// does -- and `config_parse_exec_output`, which ignores a path that is
/// not absolute once resolved.
#[test]
fn a_service_whose_streams_the_journal_reads_or_a_conversation_carries_is_let_through() {
    let mut cases = vec![
        String::new(),
        "StandardOutput=inherit\n".to_owned(),
        "StandardOutput=inherit\nStandardError=inherit\n".to_owned(),
        "StandardInputText=hello\nStandardOutput=inherit\n".to_owned(),
        "StandardInput=data\nStandardInputData=aGVsbG8=\nStandardOutput=inherit\n".to_owned(),
        "StandardInput=file:/etc/site.conf\nStandardOutput=inherit\n".to_owned(),
        "StandardOutput=journal\nStandardOutput=file:log\n".to_owned(),
        "StandardOutput=journal\nStandardOutput=file:%n.log\n".to_owned(),
        "StandardOutput=journal\nStandardOutput=file:%Q/x\n".to_owned(),
        "StandardOutput=journal\nStandardOutput=append:/var/log/%\n".to_owned(),
        "StandardOutput=journal\nStandardOutput=append:\n".to_owned(),
        "StandardOutput=journal\nStandardOutput=fd:\n".to_owned(),
        "StandardInput=tty\nStandardInput=fd:\nStandardInput=keyboard\nStandardOutput=tty\n"
            .to_owned(),
    ];
    for journal in [
        "journal",
        "journal+console",
        "kmsg",
        "kmsg+console",
        "syslog",
        "syslog+console",
    ] {
        cases.push(format!("StandardOutput={journal}\n"));
        cases.push(format!("StandardError={journal}\n"));
        cases.push(format!("StandardOutput={journal}\nStandardError=inherit\n"));
    }
    for terminal in ["tty", "tty-force", "tty-fail"] {
        cases.push(format!("StandardInput={terminal}\n"));
        cases.push(format!(
            "StandardInput={terminal}\nStandardOutput=tty\nStandardError=journal\n"
        ));
    }
    for (input, output) in [
        ("socket", "socket"),
        ("fd", "fd:stdin"),
        ("fd:answers", "fd:answers"),
    ] {
        cases.push(format!("StandardInput={input}\n"));
        cases.push(format!(
            "StandardInput={input}\nStandardOutput={output}\nStandardError=journal\n"
        ));
        cases.push(format!("StandardInput={input}\nStandardOutput=journal\n"));
    }
    for lines in &cases {
        assert_eq!(site_with(lines, &[]), None, "{lines}");
    }
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: a service is refused
/// where either stream leads where no journal reads it -- nowhere, to a
/// file of its own, to a terminal or a connection its input is not --
/// named by its unit, its stream and the lead, the output before the
/// error. Technique: partition by lead and by stream, with the boundary
/// of a connection by another name. Oracle: systemd.exec(5) -- `fd` alone
/// names the stream's own descriptor (`stdin`, `stdout`, `stderr`).
#[test]
fn a_stream_no_journal_reads_is_refused_naming_where_it_leads() {
    let output = "standard output";
    let error = "standard error";
    let file = |path: &str| Unread::File(path.to_owned());
    for (lines, stream, lead) in [
        ("StandardOutput=null\n", output, Unread::Nowhere),
        ("StandardError=null\n", error, Unread::Nowhere),
        (
            "StandardOutput=null\nStandardError=journal\n",
            output,
            Unread::Nowhere,
        ),
        (
            "StandardOutput=file:/var/log/site.log\n",
            output,
            file("/var/log/site.log"),
        ),
        (
            "StandardError=append:/var/log/site.err\n",
            error,
            file("/var/log/site.err"),
        ),
        (
            "StandardOutput=truncate:/run/site.out\n",
            output,
            file("/run/site.out"),
        ),
        (
            "StandardInput=file:/etc/site.conf\nStandardOutput=file:/var/log/site.log\n",
            output,
            file("/var/log/site.log"),
        ),
        // A file is no conversation, even the one its input is.
        (
            "StandardInput=file:/run/site.sock\nStandardOutput=file:/run/site.sock\n\
             StandardError=journal\n",
            output,
            file("/run/site.sock"),
        ),
        (
            "StandardInput=file:/var/log/app.log\nStandardOutput=append:/var/log/app.log\n",
            output,
            file("/var/log/app.log"),
        ),
        ("StandardOutput=tty\n", output, Unread::Terminal),
        (
            "StandardInput=socket\nStandardError=tty\n",
            error,
            Unread::Terminal,
        ),
        ("StandardOutput=socket\n", output, Unread::Connection),
        (
            "StandardInput=tty\nStandardError=fd:answers\n",
            error,
            Unread::Connection,
        ),
        (
            "StandardInput=fd:questions\nStandardOutput=fd:answers\n",
            output,
            Unread::Connection,
        ),
        (
            "StandardInput=socket\nStandardOutput=fd:socket\n",
            output,
            Unread::Connection,
        ),
        (
            "StandardInput=fd\nStandardOutput=fd\n",
            output,
            Unread::Connection,
        ),
    ] {
        assert_eq!(
            site_with(lines, &[]),
            Some((site_unit(), stream, lead)),
            "{lines}"
        );
    }
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: the refusal says what
/// it found as a person reads it. Technique: partition by lead. Oracle:
/// the lead's own words.
#[test]
fn where_a_stream_leads_is_said_in_words() {
    for (lead, words) in [
        (Unread::Nowhere, "nowhere (null)"),
        (
            Unread::File("/var/log/site.log".to_owned()),
            "to a file of its own, /var/log/site.log",
        ),
        (Unread::Terminal, "to a terminal its standard input is not"),
        (
            Unread::Connection,
            "to a connection its standard input is not",
        ),
    ] {
        assert_eq!(lead.to_string(), words);
    }
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: a service's streams
/// are read as systemd reads its unit -- the last assignment that names a
/// lead, of the unit's file and every drop-in over it, the drop-in of the
/// directory that takes precedence before another's of the same name, a
/// unit of a directory that takes precedence before another's of the same
/// name, a template among them. Technique: state transition over the
/// assignments in the order systemd reads them. Oracle: systemd.unit(5)'s
/// unit load path and drop-ins, and systemd's `config_parse_exec_output`,
/// which ignores a value it cannot read -- an empty one, a file by a
/// relative path -- and keeps the one before it.
#[test]
fn a_service_s_streams_are_the_last_its_unit_and_drop_ins_say() {
    let packaged = format!("{SHIPPED}/thing-worker.service");
    let template = format!("{SHIPPED}/thing-receive@.service");
    let nowhere = Some((packaged.clone(), "standard output", Unread::Nowhere));
    let quiet = service("StandardOutput=null\n");
    let said = service("StandardOutput=journal\n");
    for (drop_in, contents, expected) in [
        (
            "thing-worker.service.d/50-log.conf",
            "[Service]\nStandardOutput=journal\n",
            None,
        ),
        (
            "thing-.service.d/50-log.conf",
            "[Service]\nStandardOutput=kmsg\n",
            None,
        ),
        (
            "service.d/50-log.conf",
            "[Service]\nStandardOutput=journal+console\n",
            None,
        ),
        (
            "thing-worker.service.d/50-log.conf",
            "[Service]\nStandardOutput=\n",
            nowhere.clone(),
        ),
        (
            "thing-worker.service.d/50-log.conf",
            "[Service]\nStandardOutput=loudly\n",
            nowhere.clone(),
        ),
        (
            "thing-worker.service.d/50-log.conf",
            "[Unit]\nStandardOutput=journal\n",
            nowhere.clone(),
        ),
    ] {
        let found = unlogged(&[
            (&packaged, &quiet),
            (&format!("{WRITTEN}/{drop_in}"), contents),
        ]);
        assert_eq!(found, expected, "{drop_in}: {contents}");
    }
    // The machine's drop-in of a name takes the place of a package's.
    assert_eq!(
        unlogged(&[
            (&packaged, &quiet),
            (
                &format!("{SHIPPED}/thing-worker.service.d/50-log.conf"),
                "[Service]\nStandardOutput=journal\n"
            ),
            (
                &format!("{WRITTEN}/thing-worker.service.d/50-log.conf"),
                "[Service]\nStandardOutput=null\n"
            ),
        ]),
        nowhere
    );
    // A drop-in that says nowhere after a unit that said the journal.
    assert_eq!(
        unlogged(&[
            (&packaged, &said),
            (
                &format!("{WRITTEN}/thing-worker.service.d/90-quiet.conf"),
                "[Service]\nStandardOutput=null\n"
            ),
        ]),
        nowhere
    );
    // A template is read as each of its instances will be.
    assert_eq!(
        unlogged(&[(
            &template,
            &service("StandardInput=socket\nStandardError=file:/tmp/e\n")
        )]),
        Some((
            template.clone(),
            "standard error",
            Unread::File("/tmp/e".to_owned())
        ))
    );
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: of units of one name,
/// the one in the directory that takes precedence is the one read, and a
/// unit any directory of the manager alone holds is read. Technique:
/// partition by directory of the machine's manager's search path. Oracle:
/// systemd.unit(5), "Unit File Load Path".
#[test]
fn of_units_of_one_name_the_one_in_the_directory_that_takes_precedence_is_read() {
    let packaged = format!("{SHIPPED}/thing-worker.service");
    let quiet = service("StandardOutput=null\n");
    let said = service("StandardOutput=journal\n");
    // A unit of a directory that takes precedence over a package's is the
    // one read; one that alone holds its name is read wherever it is.
    for (path, unit, expected) in [
        (
            "/etc/systemd/system.control/thing-worker.service",
            said.as_str(),
            None,
        ),
        (
            "/usr/local/lib/systemd/system/thing-worker.service",
            said.as_str(),
            None,
        ),
        (
            "/etc/systemd/system.attached/thing-worker.service",
            said.as_str(),
            None,
        ),
    ] {
        assert_eq!(
            unlogged(&[(&packaged, &quiet), (path, unit)]),
            expected,
            "{path}"
        );
    }
    for path in [
        "/etc/systemd/system.control/thing-worker.service",
        "/usr/local/lib/systemd/system/thing-worker.service",
    ] {
        assert_eq!(
            unlogged(&[(&packaged, &said), (path, &quiet)]),
            Some((path.to_owned(), "standard output", Unread::Nowhere)),
            "{path}"
        );
    }
    assert_eq!(
        unlogged(&[
            (&packaged, &said),
            ("/lib/systemd/system/thing-worker.service", &quiet)
        ]),
        None
    );
    let local = "/usr/local/lib/systemd/system/local.service";
    assert_eq!(
        unlogged(&[(local, &quiet)]),
        Some((local.to_owned(), "standard output", Unread::Nowhere))
    );
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: what a unit leaves
/// to its manager is judged by the manager's defaults as the image
/// configures them -- a package that changes `DefaultStandardOutput=`
/// changes every unit that says nothing -- and only where systemd takes
/// them: errors the manager's default only where the output is left to
/// it too and the input is no stream both ways. Technique: partition by
/// where the setting is (its main file in /etc or in /usr/lib, a drop-in),
/// by the section, by the value (a lead, `inherit`, and a connection or a
/// file, which the manager may not name) and by what the unit says beside
/// it. Oracle: systemd-system.conf(5), and systemd's `service_fix_stdio`
/// and `setup_output` -- output that still inherits from nothing is
/// `/dev/null` for the machine's manager.
#[test]
fn what_a_unit_leaves_unsaid_is_the_manager_s_default_as_the_image_sets_it() {
    let output = Some((site_unit(), "standard output", Unread::Nowhere));
    let error = Some((site_unit(), "standard error", Unread::Nowhere));
    for (lines, path, text, expected) in [
        (
            "",
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultStandardOutput=null\n",
            output.clone(),
        ),
        (
            "",
            "/usr/lib/systemd/system.conf",
            "[Manager]\nDefaultStandardOutput=null\n",
            output.clone(),
        ),
        (
            "",
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultStandardError=null\n",
            error.clone(),
        ),
        (
            "StandardOutput=journal\n",
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultStandardError=null\n",
            None,
        ),
        (
            "StandardInput=socket\n",
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultStandardError=null\n",
            None,
        ),
        (
            "",
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultStandardOutput=inherit\n",
            output.clone(),
        ),
        (
            "StandardInput=tty\n",
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultStandardOutput=null\nDefaultStandardError=null\n",
            None,
        ),
        (
            "",
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultStandardOutput=file:/var/log/all\n",
            None,
        ),
        (
            "",
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultStandardOutput=socket\n",
            None,
        ),
        (
            "",
            "/etc/systemd/system.conf",
            "[Journal]\nDefaultStandardOutput=null\n",
            None,
        ),
        (
            "StandardOutput=journal\nStandardError=journal\n",
            "/etc/systemd/system.conf",
            "[Manager]\nDefaultStandardOutput=null\nDefaultStandardError=null\n",
            None,
        ),
        (
            "",
            "/usr/lib/systemd/system.conf.d/50-quiet.conf",
            "[Manager]\nDefaultStandardOutput=null\n",
            output.clone(),
        ),
        (
            "",
            "/usr/local/lib/systemd/system.conf.d/50-quiet.conf",
            "[Manager]\nDefaultStandardOutput=null\n",
            output.clone(),
        ),
    ] {
        assert_eq!(
            site_with(lines, &[(path, text)]),
            expected,
            "{lines} {path}: {text}"
        );
    }
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: where the manager
/// leaves output to inherit, a service's output is the file its input is,
/// a file of its own the journal does not read, and refused for it.
/// Technique: partition by what the unit says of its errors. Oracle:
/// systemd's `setup_output` -- output that inherits from a file input is
/// that file -- and `service_fix_stdio`, which holds a file no stream both
/// ways.
#[test]
fn output_inherited_from_a_file_input_is_that_file_and_refused() {
    let inherit = [(
        "/etc/systemd/system.conf",
        "[Manager]\nDefaultStandardOutput=inherit\n",
    )];
    let file = Unread::File("/run/site.sock".to_owned());
    assert_eq!(
        site_with("StandardInput=file:/run/site.sock\n", &inherit),
        Some((site_unit(), "standard output", file.clone()))
    );
    assert_eq!(
        site_with(
            "StandardInput=file:/run/site.sock\nStandardError=journal\n",
            &inherit
        ),
        Some((site_unit(), "standard output", file))
    );
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: a file's path is
/// judged once its specifiers are resolved, so a file of its own named by
/// a directory's specifier is refused as one named by its path -- the
/// machine's manager's by the path the image determines, a person's as
/// written. Technique: partition by specifier (the log, runtime, state,
/// cache and configuration directories, a unit's name in an absolute
/// path), by stream, input and manager. Oracle: systemd.unit(5),
/// "Specifiers", and systemd's `config_parse_exec_output` and
/// `config_parse_exec_input` -- `unit_path_printf`, then
/// `PATH_CHECK_ABSOLUTE`.
#[test]
fn a_file_named_by_its_specifiers_is_a_file_of_its_own() {
    let output = "standard output";
    let error = "standard error";
    let file = |path: &str| Unread::File(path.to_owned());
    for (lines, stream, lead) in [
        (
            "StandardOutput=append:%L/app.log\n",
            output,
            file("/var/log/app.log"),
        ),
        (
            "StandardError=file:%t/site/err\n",
            error,
            file("/run/site/err"),
        ),
        (
            "StandardOutput=truncate:%S/site/out\n",
            output,
            file("/var/lib/site/out"),
        ),
        (
            "StandardOutput=file:%C/site.out\n",
            output,
            file("/var/cache/site.out"),
        ),
        (
            "StandardOutput=file:/var/log/%n.log\n",
            output,
            file("/var/log/site.service.log"),
        ),
        (
            "StandardOutput=journal\nStandardOutput=file:%E/site.out\n",
            output,
            file("/etc/site.out"),
        ),
    ] {
        assert_eq!(
            site_with(lines, &[]),
            Some((site_unit(), stream, lead)),
            "{lines}"
        );
    }
    // An input by a specifier is the file output inherits.
    assert_eq!(
        site_with(
            "StandardInput=file:%S/site/in\nStandardError=journal\n",
            &[(
                "/etc/systemd/system.conf",
                "[Manager]\nDefaultStandardOutput=inherit\n"
            )]
        ),
        Some((site_unit(), output, file("/var/lib/site/in")))
    );
    // A person's manager determines its directories on the machine alone:
    // the path is said as written.
    let user = "/usr/lib/systemd/user/alarms.service";
    for (value, said) in [
        ("append:%L/alarms.log", "%L/alarms.log"),
        ("file:%h/alarms.err", "%h/alarms.err"),
        ("file:/tmp/%i.err", "/tmp/%i.err"),
    ] {
        assert_eq!(
            unlogged(&[(user, &service(&format!("StandardError={value}\n")))]),
            Some((user.to_owned(), error, file(said))),
            "{value}"
        );
    }
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: the manager's
/// configuration is read as systemd reads it -- its file, the first found
/// of /etc's and /usr/lib's, then its drop-ins by name, the one of the
/// directory that takes precedence before another's of the same name, only
/// `.conf` files directly in the directory. Technique: state transition
/// over the files in the order systemd reads them. Oracle:
/// systemd-system.conf(5), "Configuration Directories and Precedence".
#[test]
fn the_manager_s_configuration_is_read_in_systemd_s_order() {
    let output = Some((site_unit(), "standard output", Unread::Nowhere));
    let null = "[Manager]\nDefaultStandardOutput=null\n";
    let journal = "[Manager]\nDefaultStandardOutput=journal\n";
    for (files, expected) in [
        (
            vec![
                (
                    "/etc/systemd/system.conf",
                    "[Manager]\n#DefaultStandardOutput=journal\n",
                ),
                ("/usr/lib/systemd/system.conf", null),
            ],
            None,
        ),
        (
            vec![
                ("/usr/lib/systemd/system.conf.d/50-quiet.conf", null),
                ("/etc/systemd/system.conf.d/50-quiet.conf", journal),
            ],
            None,
        ),
        (
            vec![
                ("/etc/systemd/system.conf.d/10-quiet.conf", null),
                ("/usr/lib/systemd/system.conf.d/20-said.conf", journal),
            ],
            None,
        ),
        (
            vec![
                ("/etc/systemd/system.conf", journal),
                ("/etc/systemd/system.conf.d/90-quiet.conf", null),
                ("/etc/systemd/system.conf.d/notes.txt", journal),
                ("/etc/systemd/system.conf.d/deeper/a.conf", journal),
            ],
            output,
        ),
    ] {
        assert_eq!(site_with("", &files), expected, "{files:?}");
    }
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: the journal's own
/// daemon, whose words cannot go through itself, is the one service the
/// rule is about rather than for -- the machine's journal and a
/// namespace's, by the names of their units, for a stream that goes
/// nowhere and no other lead -- and a unit beside it, of a similar name,
/// is held to it. Technique: partition by unit name, with the boundary of
/// a name that shares the daemon's prefix, and by lead. Oracle: systemd's
/// `systemd-journald.service` and `systemd-journald@.service`, which send
/// their streams nowhere and log to the kernel's buffer
/// (systemd-journald.service(8)); measured on a desktop image of
/// 2026-12-24, whose journald unit says `StandardOutput=null`.
#[test]
fn the_journal_s_own_daemon_is_what_the_rule_is_about_and_no_unit_beside_it() {
    let quiet = service("StandardOutput=null\n");
    for name in ["systemd-journald.service", "systemd-journald@.service"] {
        assert_eq!(
            unlogged(&[(&format!("{SHIPPED}/{name}"), &quiet)]),
            None,
            "{name}"
        );
    }
    for name in [
        "systemd-journal-flush.service",
        "systemd-journald-audit.service",
    ] {
        let unit = format!("{SHIPPED}/{name}");
        assert_eq!(
            unlogged(&[(&unit, &quiet)]),
            Some((unit.clone(), "standard output", Unread::Nowhere)),
            "{name}"
        );
    }
    // Its words that go nowhere, and no other lead: a file of its own is
    // as refused for it as for any other, said by a drop-in of the machine.
    let journald = format!("{SHIPPED}/systemd-journald.service");
    for (drop_in, lead) in [
        (
            "StandardError=file:/var/log/j\n",
            Unread::File("/var/log/j".to_owned()),
        ),
        ("StandardError=tty\n", Unread::Terminal),
    ] {
        assert_eq!(
            unlogged(&[
                (&journald, &quiet),
                (
                    &format!("{WRITTEN}/systemd-journald.service.d/50-log.conf"),
                    &format!("[Service]\n{drop_in}")
                ),
            ]),
            Some((journald.clone(), "standard error", lead)),
            "{drop_in}"
        );
    }
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: a person's services
/// are held to the journal as the machine's are, read from the person's
/// manager's own directories and with its own defaults -- `user.conf`,
/// never `system.conf` -- and the machine's are named first. Technique:
/// partition by manager (the machine's, a person's), by where a unit is
/// (each directory of the person's manager) and by which manager's
/// configuration changes a default. Oracle: systemd.unit(5)'s user unit
/// load path, systemd-user.conf(5), and systemd's `setup_output` -- output
/// that inherits from nothing, for a process the person's manager starts,
/// is the manager's own, the journal its unit gives it.
#[test]
fn a_person_s_services_are_held_to_the_journal_with_their_manager_s_defaults() {
    let user = "/usr/lib/systemd/user/alarms.service";
    let plain = service("");
    let quiet = service("StandardError=null\n");
    let nowhere = |unit: &str, stream| Some((unit.to_owned(), stream, Unread::Nowhere));
    assert_eq!(unlogged(&[(user, &plain)]), None);
    for directory in [
        "/etc/xdg/systemd/user",
        "/etc/systemd/user",
        "/usr/local/share/systemd/user",
        "/usr/share/systemd/user",
        "/usr/local/lib/systemd/user",
        "/usr/lib/systemd/user",
    ] {
        let unit = format!("{directory}/site.service");
        assert_eq!(
            unlogged(&[(&unit, &quiet)]),
            nowhere(&unit, "standard error"),
            "{unit}"
        );
    }
    assert_eq!(
        unlogged(&[
            (user, &quiet),
            (
                "/etc/systemd/user/alarms.service.d/50-log.conf",
                "[Service]\nStandardError=journal\n"
            )
        ]),
        None
    );
    for (configuration, value, expected) in [
        (
            "/etc/systemd/user.conf",
            "null",
            nowhere(user, "standard output"),
        ),
        (
            "/usr/lib/systemd/user.conf.d/50-quiet.conf",
            "null",
            nowhere(user, "standard output"),
        ),
        ("/etc/systemd/user.conf", "inherit", None),
        ("/etc/systemd/system.conf", "null", None),
    ] {
        assert_eq!(
            unlogged(&[
                (user, &plain),
                (
                    configuration,
                    &format!("[Manager]\nDefaultStandardOutput={value}\n")
                )
            ]),
            expected,
            "{configuration}: {value}"
        );
    }
    let machine = format!("{WRITTEN}/zz.service");
    assert_eq!(
        unlogged(&[(user, &quiet), (&machine, &quiet)]),
        nowhere(&machine, "standard error")
    );
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: the build refuses the
/// image, names the lines that lead the stream where it leads, and says
/// what to do. Technique: partition by where the line is (the unit, a
/// drop-in, the manager's configuration, an input followed). Oracle:
/// CONTRIBUTING section 12d, and the files of each case.
#[test]
fn a_build_refuses_a_service_whose_stream_no_journal_reads_and_says_where_it_belongs() {
    let image = unit_files(&[(&site_unit(), &service("StandardOutput=null\n"))]);
    let refusal = audit::every_service_logs_to_the_journal(&image, &audit::Asked::default())
        .expect_err("refused");
    assert!(
        matches!(refusal, audit::Carries::Unlogged { .. }),
        "{refusal:?}"
    );
    let said = atomos_error::said(&refusal);
    for words in [
        "/etc/systemd/system/site.service",
        "standard output nowhere (null) by StandardOutput=null in \
         /etc/systemd/system/site.service,",
        "logs to the journal",
        "DefaultStandardOutput=",
        "the stream its standard input is",
        "a drop-in of the module that installs the package",
    ] {
        assert!(said.contains(words), "{words}: {said}");
    }
    let by = |files: &[(&str, &str)]| match audit::every_service_logs_to_the_journal(
        &unit_files(files),
        &audit::Asked::default(),
    ) {
        Err(audit::Carries::Unlogged { by, .. }) => by,
        other => panic!("not refused as unlogged: {other:?}"),
    };
    let site = site_unit();
    let conf = "/etc/systemd/system.conf";
    let drop_in = format!("{WRITTEN}/site.service.d/50-quiet.conf");
    assert_eq!(
        by(&[
            (&site, &service("StandardOutput=journal\n")),
            (&drop_in, "[Service]\nStandardError=null\n"),
        ]),
        format!("StandardError=null in {drop_in}")
    );
    assert_eq!(
        by(&[
            (&site, &service("StandardError=inherit\n")),
            (conf, "[Manager]\nDefaultStandardOutput=null\n"),
        ]),
        format!("DefaultStandardOutput=null in {conf}")
    );
    assert_eq!(
        by(&[
            (
                &site,
                &service("StandardInput=file:/run/in\nStandardError=inherit\n")
            ),
            (conf, "[Manager]\nDefaultStandardOutput=inherit\n"),
        ]),
        format!(
            "DefaultStandardOutput=inherit in {conf}, then StandardInput=file:/run/in in {site}"
        )
    );
    assert_eq!(
        by(&[
            (
                &site,
                &service("StandardOutput=tty\nStandardError=inherit\n")
            ),
            (conf, "[Manager]\nDefaultStandardOutput=inherit\n"),
        ]),
        format!("StandardOutput=tty in {site}")
    );
    // Output that inherits from nothing, nothing saying so: only a
    // manager's `inherit` brings it there, so it is named.
    assert_eq!(
        by(&[
            (&site, &service("")),
            (conf, "[Manager]\nDefaultStandardOutput=inherit\n"),
        ]),
        format!("DefaultStandardOutput=inherit in {conf}")
    );
}

/// The units of `thing`, a package a project adds -- `thing-worker`, its
/// errors nowhere; `thing-tray`, a person's, likewise -- and of
/// `thing-common`, what it depends on, its output to a file of its own,
/// listed under `/lib` as Debian's merged `/usr` lays it; `relay`, a
/// module's, depends on `thing-common` too, and `stray`, which nobody
/// asked for, ships a unit that sends its output nowhere where `stray`;
/// `base-tool`, Debian's base, depends on `thing-common` where `based`.
fn things(stray: bool, based: bool) -> Rootfs {
    let quiet = service("StandardError=null\n");
    let mut files = vec![
        (format!("{SHIPPED}/thing-worker.service"), quiet.clone()),
        (
            "/usr/lib/systemd/user/thing-tray.service".to_owned(),
            quiet.clone(),
        ),
        (
            format!("{SHIPPED}/thing-common.service"),
            service("StandardOutput=file:/var/log/thing.log\n"),
        ),
        (
            "/var/lib/dpkg/info/thing:amd64.list".to_owned(),
            format!(
                "/.\n{SHIPPED}/thing-worker.service\n/usr/lib/systemd/user/thing-tray.service\n"
            ),
        ),
        (
            "/var/lib/dpkg/info/thing-common.list".to_owned(),
            "/lib/systemd/system/thing-common.service\n".to_owned(),
        ),
        // Beside the lists, what is no list.
        (
            "/var/lib/dpkg/info/thing.md5sums".to_owned(),
            format!("0  {SHIPPED}/thing-worker.service\n"),
        ),
    ];
    let mut status = vec![
        "Package: thing\nDepends: thing-common (>= 1)".to_owned(),
        "Package: thing-common".to_owned(),
        "Package: relay\nDepends: thing-common".to_owned(),
        format!(
            "Package: base-tool\nPriority: required{}",
            if based { "\nDepends: thing-common" } else { "" }
        ),
    ];
    if stray {
        files.push((format!("{SHIPPED}/stray.service"), quiet));
        files.push((
            "/var/lib/dpkg/info/stray.list".to_owned(),
            format!("{SHIPPED}/stray.service\n"),
        ));
        status.push("Package: stray".to_owned());
    }
    let status = status
        .iter()
        .map(|paragraph| format!("{paragraph}\nStatus: install ok installed\nVersion: 1\n"))
        .collect::<Vec<_>>()
        .join("\n");
    files.push((atomos_debian::status::PATH.to_owned(), status));
    let files: Vec<(&str, &str)> = files
        .iter()
        .map(|(path, contents)| (path.as_str(), contents.as_str()))
        .collect();
    unit_files(&files)
}

/// What the rule of the journal says of `image`, the person having asked
/// for `person` and atomos for `atomos`: the warnings' texts, or the unit
/// it refuses.
fn told(image: &Rootfs, person: &[&str], atomos: &[&str]) -> Result<Vec<String>, String> {
    let asked = audit::Asked {
        person: person.to_vec(),
        atomos: atomos.to_vec(),
    };
    match audit::every_service_logs_to_the_journal(image, &asked) {
        Ok(told) => Ok(told
            .into_iter()
            .map(|warning| {
                assert_eq!(warning.id(), "stream-past-the-journal");
                warning.text
            })
            .collect()),
        Err(audit::Carries::Unlogged { unit, .. }) => Err(unit),
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: a service of a
/// package the person alone adds -- by the project's `packages`, or as
/// what such a package depends on -- whose stream no journal reads is
/// told, not refused: a warning naming the unit, the stream, the lines,
/// what is lost and the drop-in that mends it, for each manager's units;
/// errors that follow the output are the output's one finding.
/// Technique: scenario, one image with a package, its dependency and a
/// person's unit. Oracle: CONTRIBUTING section 12d as amended on
/// 2026-12-25, and the files of the case.
#[test]
fn a_service_of_a_package_the_person_alone_adds_is_told_not_refused() {
    let common = format!("{SHIPPED}/thing-common.service");
    let worker = format!("{SHIPPED}/thing-worker.service");
    let tray = "/usr/lib/systemd/user/thing-tray.service";
    assert_eq!(
        told(&things(false, false), &["thing"], &[]),
        Ok(vec![
            format!(
                "{common:?} of thing-common, which the project's `packages` brings, sends its \
                 standard output to a file of its own, /var/log/thing.log by \
                 StandardOutput=file:/var/log/thing.log in {common}: what it says there is in no \
                 journal, and the machine's logs and `journalctl -u thing-common.service` hold \
                 none of it. A drop-in /etc/systemd/system/thing-common.service.d/journal.conf \
                 holding `[Service]` and `StandardOutput=journal` sends it to the journal"
            ),
            format!(
                "{worker:?} of thing, which the project's `packages` brings, sends its standard \
                 error nowhere (null) by StandardError=null in {worker}: what it says there is \
                 in no journal, and the machine's logs and `journalctl -u thing-worker.service` \
                 hold none of it. A drop-in /etc/systemd/system/thing-worker.service.d/journal.conf \
                 holding `[Service]` and `StandardError=journal` sends it to the journal"
            ),
            format!(
                "{tray:?} of thing, which the project's `packages` brings, sends its standard \
                 error nowhere (null) by StandardError=null in {tray}: what it says there is in \
                 no journal, and the machine's logs and `journalctl -u thing-tray.service` hold \
                 none of it. A drop-in /etc/systemd/user/thing-tray.service.d/journal.conf \
                 holding `[Service]` and `StandardError=journal` sends it to the journal"
            ),
        ])
    );
    // Nothing to tell where every stream reaches the journal.
    assert_eq!(told(&unit_files(&[]), &["thing"], &[]), Ok(vec![]));
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: a service of a
/// package atomos brings is refused, whoever else asked for it -- a
/// module's step by name, what a module's package or Debian's base
/// depends on -- as is one of a package nobody asked for, and a unit no
/// package ships, which atomos wrote: a package that comes both ways is
/// atomos's. Technique: partition by who brings the unit's package (the
/// person and a module by name, the person and a module's dependency, the
/// person and the base, nobody, no package). Oracle: CONTRIBUTING section
/// 12d as amended on 2026-12-25 -- refused, with the drop-in in the
/// module that installs the package.
#[test]
fn a_service_of_a_package_atomos_brings_is_refused_whoever_else_asked() {
    let common = format!("{SHIPPED}/thing-common.service");
    let worker = format!("{SHIPPED}/thing-worker.service");
    for (image, atomos, refused) in [
        (things(false, false), &["thing"][..], &common),
        (things(false, false), &["relay"][..], &common),
        (things(false, true), &[][..], &common),
        (
            things(true, false),
            &[][..],
            &format!("{SHIPPED}/stray.service"),
        ),
    ] {
        assert_eq!(
            told(&image, &["thing"], atomos),
            Err(refused.clone()),
            "{atomos:?}"
        );
    }
    // A package both the project and a module's step name is atomos's,
    // and refused; the project's alone, told.
    let only_worker = unit_files(&[
        (&worker, &service("StandardError=null\n")),
        ("/var/lib/dpkg/info/thing.list", &format!("{worker}\n")),
        (
            atomos_debian::status::PATH,
            "Package: thing\nStatus: install ok installed\nVersion: 1\n",
        ),
    ]);
    assert_eq!(
        told(&only_worker, &["thing"], &["thing"]),
        Err(worker.clone())
    );
    assert_eq!(
        told(&only_worker, &["thing"], &[]).map(|told| told.len()),
        Ok(1)
    );
    let site = site_unit();
    let mut written = vec![(site.as_str(), "[Service]\nStandardOutput=null\n")];
    written.push((atomos_debian::status::PATH, ""));
    assert_eq!(told(&unit_files(&written), &["thing"], &[]), Err(site));
    // A database that does not read is said, not guessed at.
    let unread = unit_files(&[
        (&worker, &service("StandardError=null\n")),
        (atomos_debian::status::PATH, "Package: thing\n"),
    ]);
    assert!(matches!(
        audit::every_service_logs_to_the_journal(&unread, &audit::Asked::default()),
        Err(audit::Carries::Database { .. })
    ));
}

/// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: who asked for a
/// package is read from the build's plan -- the project's `packages`, each
/// once, for the person; what every other step installs by name for
/// atomos, a name both ask for among them. Technique: partition by who
/// asks for a name (the person, a module, both), with the boundary of a
/// plan that installs nothing. Oracle: the `packages`
/// module, whose one step installs the project's list, each name once.
#[test]
fn who_asked_for_a_package_is_read_from_the_plan() {
    use atomos_engine::plan::{Plan, Planned};
    use atomos_modulekit::module::ModuleId;
    let config = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        "packages:\n  - thing\n  - iperf3\n",
    )
    .expect("the case reads");
    let step = |module: &'static str, names: &[&str]| {
        let mut step = atomos_modulekit::step::Step::new(
            ModuleId::new(module),
            "a step",
            atomos_modulekit::limit::Limit::minutes(1),
        );
        step.installs = names.iter().map(|name| (*name).to_owned()).collect();
        Planned {
            step,
            module: ModuleId::new(module),
            key: atomos_engine::keys::Key::root(),
            installs: true,
        }
    };
    let plan = Plan {
        steps: vec![
            step("drivers", &["firmware", "iperf3"]),
            step("packages", &["iperf3", "thing"]),
        ],
    };
    assert_eq!(
        audit::Asked::of(&config, &plan),
        audit::Asked {
            person: vec!["thing", "iperf3"],
            atomos: vec!["firmware", "iperf3"],
        }
    );
    // A plan that installs nothing: the project's list is still the
    // person's, and nothing is atomos's.
    assert_eq!(
        audit::Asked::of(&config, &Plan { steps: vec![] }),
        audit::Asked {
            person: vec!["thing", "iperf3"],
            atomos: vec![],
        }
    );
}

proptest::proptest! {
    /// Verifies: REQ-BUILD-13, STD-DIAG-04. Requirement: whatever a unit
    /// and the manager say of the streams, the rule answers and never
    /// panics; a drop-in that sends both streams to the journal always
    /// makes the unit pass; one that sends its output nowhere always makes
    /// it refused, for its output. Technique: property (two invariants
    /// over an arbitrary unit and manager configuration). Oracle: systemd.unit(5) -- the
    /// last drop-in's assignment is the one in effect.
    #[test]
    fn a_last_drop_in_decides_a_service_s_streams_whatever_came_before(
        unit in "(\\PC|\n|=|\\[Service\\]|StandardInput=(tty|socket|null|data|fd|file:/x)|StandardOutput=(inherit|null|tty|socket|fd|journal|file:/x)|StandardError=(inherit|null|journal|append:/y)){0,30}",
        manager in "(\\PC|\n|=|\\[Manager\\]|DefaultStandard(Output|Error)=(inherit|null|tty|journal|kmsg)){0,20}",
    ) {
        let drop_in = format!("{WRITTEN}/site.service.d/zz.conf");
        let conf = "/etc/systemd/system.conf";
        let site = site_unit();
        let _ = unlogged(&[(&site, &unit), (conf, &manager)]);
        let said = unlogged(&[
            (&site, &unit),
            (conf, &manager),
            (&drop_in, "[Service]\nStandardOutput=journal\nStandardError=journal\n"),
        ]);
        proptest::prop_assert_eq!(said, None);
        let quiet = unlogged(&[
            (&site, &unit),
            (conf, &manager),
            (&drop_in, "[Service]\nStandardOutput=null\n"),
        ]);
        proptest::prop_assert_eq!(
            quiet,
            Some((site.clone(), "standard output", Unread::Nowhere))
        );
    }
}
