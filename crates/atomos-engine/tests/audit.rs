// SPDX-License-Identifier: Apache-2.0

//! What a finished image must not contain.
//!
//! The positives are easy to write and the **negatives** are the ones that
//! decide whether this is usable: a check that called a certificate or a public
//! key a secret would be a check somebody switches off, and then the image with
//! the real key in it ships.

#[path = "audit/bus_policy.rs"]
mod bus_policy;

use atomos_engine::audit;
use atomos_modulekit::rootfs::{Entry, Owner, Rootfs, Unresolvable};

/// The rule of the journal, its cases beside the rest.
#[path = "audit/journal.rs"]
mod journal;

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

/// What the audit says of an image holding `entry` at `path`, and a
/// directory above it.
fn raising(path: &str, entry: Entry) -> Result<(), audit::Carries> {
    let mut entries = std::collections::BTreeMap::new();
    entries.insert("usr".to_owned(), Entry::directory(0o755));
    entries.insert("usr/bin".to_owned(), Entry::directory(0o755));
    entries.insert(path.to_owned(), entry);
    audit::fit_to_ship(&Rootfs::seeded(entries).expect("a tree the image can hold"))
}

/// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
#[test]
fn a_file_that_raises_a_privilege_is_refused_whatever_raises_it() {
    for (entry, raises) in [
        (
            Entry::file("ELF", 0o4755),
            "is set-user-ID or set-group-ID (4755)",
        ),
        (
            Entry::file("ELF", 0o2755),
            "is set-user-ID or set-group-ID (2755)",
        ),
        (
            Entry::file("ELF", 0o4754).owned_by(Owner::user(0, 0)),
            "is set-user-ID or set-group-ID (4754)",
        ),
        (
            Entry::file("ELF", 0o755).with_xattr("security.capability", [1, 0, 0, 2]),
            "carries file capabilities (security.capability)",
        ),
    ] {
        let Err(audit::Carries::RaisesPrivilege { path, raises: said }) =
            raising("usr/bin/elevates", entry)
        else {
            panic!("{raises}: a file that raises a privilege");
        };
        assert_eq!(
            (path.as_str(), said.as_str()),
            ("/usr/bin/elevates", raises)
        );
    }
    // A second name of such a file is refused as the file is, and named
    // first where it comes first.
    let mut entries = std::collections::BTreeMap::new();
    entries.insert("usr".to_owned(), Entry::directory(0o755));
    entries.insert("usr/bin".to_owned(), Entry::directory(0o755));
    entries.insert("usr/bin/x".to_owned(), Entry::file("ELF", 0o4755));
    entries.insert(
        "usr/bin/again".to_owned(),
        Entry {
            content: atomos_modulekit::rootfs::Content::HardLink("usr/bin/x".to_owned()),
            ..Entry::file("", 0o4755)
        },
    );
    let Err(audit::Carries::RaisesPrivilege { path, .. }) =
        audit::fit_to_ship(&Rootfs::seeded(entries).expect("a tree the image can hold"))
    else {
        panic!("a second name of a set-user-ID file");
    };
    assert_eq!(path, "/usr/bin/again");
    let refusal = raising("usr/bin/elevates", Entry::file("ELF", 0o4755))
        .expect_err("refused")
        .to_string();
    assert!(
        refusal.contains("no file of an atomos image raises a privilege")
            && refusal.contains("(decision 0325)"),
        "{refusal}"
    );
}

/// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
#[test]
fn a_file_that_raises_nothing_and_a_directory_that_hands_down_its_group_ship() {
    assert!(raising("usr/bin/mount", Entry::file("ELF", 0o755)).is_ok());
    assert!(
        raising(
            "usr/bin/labelled",
            Entry::file("ELF", 0o755).with_xattr("user.atomos", [1])
        )
        .is_ok()
    );
    assert!(raising("usr/bin/sticky", Entry::file("ELF", 0o1755)).is_ok());
    assert!(raising("usr/bin/mail", Entry::directory(0o2775)).is_ok());
}

/// An image with one service file of the system bus, holding `text`.
fn bus_service(name: &str, text: &str) -> Result<(), audit::Carries> {
    let mut entries = std::collections::BTreeMap::new();
    entries.insert(
        format!("usr/share/dbus-1/system-services/{name}.service"),
        Entry::file(text, 0o644),
    );
    audit::fit_to_ship(&Rootfs::seeded(entries).expect("a tree the image can hold"))
}

/// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
#[test]
fn a_system_bus_service_systemd_does_not_start_is_refused() {
    // As NetworkManager's: the bus asks systemd for the unit.
    assert!(
        bus_service(
            "org.freedesktop.NetworkManager",
            "[D-BUS Service]\nName=org.freedesktop.NetworkManager\nExec=/bin/false\nUser=root\n\
             SystemdService=dbus-org.freedesktop.NetworkManager.service\n",
        )
        .is_ok()
    );
    // systemd's own, which the bus waits for and never starts.
    assert!(
        bus_service(
            "org.freedesktop.systemd1",
            "[D-BUS Service]\nName=org.freedesktop.systemd1\nExec=/bin/false\nUser=root\n",
        )
        .is_ok()
    );
    // As cups-pk-helper's: started by the set-user-ID helper alone.
    for text in [
        "[D-BUS Service]\nName=org.opensuse.CupsPkHelper.Mechanism\n\
         Exec=/usr/libexec/cups-pk-helper-mechanism\nUser=root\n",
        "[D-BUS Service]\nName=org.opensuse.CupsPkHelper.Mechanism\nSystemdService=\n",
    ] {
        let Err(audit::Carries::Unactivatable { path, why }) =
            bus_service("org.opensuse.CupsPkHelper.Mechanism", text)
        else {
            panic!("a service only the activation helper starts: {text}");
        };
        assert_eq!(
            path,
            "/usr/share/dbus-1/system-services/org.opensuse.CupsPkHelper.Mechanism.service"
        );
        assert!(
            why.starts_with(
                "it names no unit (SystemdService=), so org.opensuse.CupsPkHelper.Mechanism"
            ),
            "{why}"
        );
    }
    // A file not named for its name, and one that is no service file.
    for (text, said) in [
        (
            "[D-BUS Service]\nName=org.example.Other\nSystemdService=other.service\n",
            "it gives the name org.example.Other, and is not named org.example.Other.service",
        ),
        (
            "Name=org.example.Named\n",
            "its line 1 is no comment, no group and no key's value within a group",
        ),
    ] {
        let Err(audit::Carries::Unactivatable { why, .. }) = bus_service("org.example.Named", text)
        else {
            panic!("no service file a bus reads: {text}");
        };
        assert_eq!(why, said);
    }
}

/// A tree of one service file of a person's bus, `name`, saying `text`,
/// held to the image's checks.
fn session_service(name: &str, text: &str) -> Result<(), audit::Carries> {
    let mut entries = std::collections::BTreeMap::new();
    entries.insert(
        format!("usr/share/dbus-1/services/{name}.service"),
        Entry::file(text, 0o644),
    );
    audit::fit_to_ship(&Rootfs::seeded(entries).expect("a tree the image can hold"))
}

/// Verifies: REQ-SEC-3. Requirement: a person's bus starts a name only as
/// the person's instance of the unit its service file names, a unit of the
/// system's manager, so the image refuses a file of it that names none, or
/// one no person's instance can be made of (decision 0228, amended
/// 2026-12-26; the brief sessionactivation, item 1). Technique: equivalence
/// partitioning -- Debian's own files on a desktop image, an app's, and
/// each refused class. Oracle: the files as dconf-service 0.40,
/// glib-networking-services 2.80 and systemd 257 ship them;
/// `atomos_peer::unit::person_instance`.
#[test]
fn a_person_s_bus_service_that_names_no_person_s_unit_is_refused() {
    for (name, text) in [
        (
            "ca.desrt.dconf",
            "[D-BUS Service]\nName=ca.desrt.dconf\nExec=/usr/libexec/dconf-service\n\
             SystemdService=dconf.service\n",
        ),
        (
            "org.gtk.GLib.PACRunner",
            "[D-BUS Service]\nName=org.gtk.GLib.PACRunner\nExec=/usr/libexec/glib-pacrunner\n\
             SystemdService=glib-pacrunner.service\n",
        ),
        (
            "de.ts13.atomos.Clocks",
            "[D-BUS Service]\nName=de.ts13.atomos.Clocks\nExec=/bin/false\n\
             SystemdService=app-de.ts13.atomos.Clocks.service\n",
        ),
        (
            "org.freedesktop.systemd1",
            "[D-BUS Service]\nName=org.freedesktop.systemd1\nExec=/bin/false\nUser=root\n",
        ),
    ] {
        assert!(session_service(name, text).is_ok(), "{name}");
    }
    for (text, said) in [
        (
            "[D-BUS Service]\nName=org.example.Session\nExec=/usr/bin/x\n",
            "it names no unit (SystemdService=), so org.example.Session could be started only by \
             D-Bus's set-user-ID activation helper, which no image carries (decision 0325)",
        ),
        (
            "[D-BUS Service]\nName=org.example.Session\nSystemdService=session@.service\n",
            "\"session@.service\" is no unit a person's instance can be made of",
        ),
        (
            "[D-BUS Service]\nName=org.example.Session\nSystemdService=session.socket\n",
            "\"session.socket\" is no unit a person's instance can be made of",
        ),
    ] {
        let Err(audit::Carries::Unactivatable { path, why }) =
            session_service("org.example.Session", text)
        else {
            panic!("a person's bus could not start it: {text}");
        };
        assert_eq!(
            path,
            "/usr/share/dbus-1/services/org.example.Session.service"
        );
        assert!(why.starts_with(said), "{why}");
    }
    let refusal = audit::Carries::Unactivatable {
        path: "/x.service".to_owned(),
        why: "it names no service".to_owned(),
    };
    assert!(
        refusal
            .to_string()
            .starts_with("\"/x.service\" in the finished image is a bus's service file no bus can start its service by: it names no service.")
    );
    // A file that is no text, as the launcher cannot read it either.
    let mut entries = std::collections::BTreeMap::new();
    entries.insert(
        "usr/share/dbus-1/services/org.example.Binary.service".to_owned(),
        Entry::file(vec![0xff, 0xfe], 0o644),
    );
    let Err(audit::Carries::Unactivatable { why, .. }) =
        audit::fit_to_ship(&Rootfs::seeded(entries).expect("a tree the image can hold"))
    else {
        panic!("a file that is no text read");
    };
    assert!(why.starts_with("it is no text"), "{why}");
}

/// Verifies: REQ-SEC-3. Requirement: the directory a person's bus reads
/// holds no more names than the bus starts, so that the launcher leaves
/// none of a release image's out (decision 0228, amended 2026-12-26).
/// Technique: boundary value analysis, the bound and one past it; systemd's
/// own file, which the bus does not start, not counted, and a file deeper
/// than the directory not either. Oracle: `atomos_dbus::service::MOST`.
#[test]
fn a_person_s_bus_carries_no_more_names_than_it_starts() {
    let most = atomos_dbus::service::MOST;
    let services = |count: usize| {
        let mut entries = std::collections::BTreeMap::new();
        for index in 0..count {
            let name = format!("org.example.N{index:03}");
            entries.insert(
                format!("usr/share/dbus-1/services/{name}.service"),
                Entry::file(
                    format!("[D-BUS Service]\nName={name}\nSystemdService=n{index}.service\n"),
                    0o644,
                ),
            );
        }
        entries.insert(
            "usr/share/dbus-1/services/org.freedesktop.systemd1.service".to_owned(),
            Entry::file(
                "[D-BUS Service]\nName=org.freedesktop.systemd1\nExec=/bin/false\nUser=root\n",
                0o644,
            ),
        );
        entries.insert(
            "usr/share/dbus-1/services/deeper/org.example.Deeper.service".to_owned(),
            Entry::file(
                "[D-BUS Service]\nName=org.example.Deeper\nSystemdService=deeper.service\n",
                0o644,
            ),
        );
        audit::fit_to_ship(&Rootfs::seeded(entries).expect("a tree the image can hold"))
    };
    assert!(services(most).is_ok());
    let Err(audit::Carries::PastActivatable { path }) = services(most + 1) else {
        panic!("one name more than the bus starts carried");
    };
    assert_eq!(
        path,
        format!("/usr/share/dbus-1/services/org.example.N{most:03}.service")
    );
    assert!(
        audit::Carries::PastActivatable { path }
            .to_string()
            .contains(&format!("past the {most} names the bus starts"))
    );
}

/// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
#[test]
fn a_system_bus_service_is_read_through_its_links_as_the_bus_reads_it() {
    use atomos_modulekit::rootfs::Content;
    let only_the_helper =
        "[D-BUS Service]\nName=org.example.Helped\nExec=/usr/libexec/helped\nUser=root\n";
    let services = "usr/share/dbus-1/system-services";
    let directories: std::collections::BTreeMap<String, Entry> = [
        "usr",
        "usr/lib",
        "usr/lib/helped",
        "usr/share",
        "usr/share/dbus-1",
        services,
    ]
    .into_iter()
    .map(|path| (path.to_owned(), Entry::directory(0o755)))
    .collect();
    // A service file that is a hard link to one only the helper starts.
    let mut entries = directories.clone();
    entries.insert(
        "usr/lib/helped/bus".to_owned(),
        Entry::file(only_the_helper, 0o644),
    );
    entries.insert(
        format!("{services}/org.example.Helped.service"),
        Entry {
            content: Content::HardLink("usr/lib/helped/bus".to_owned()),
            ..Entry::file("", 0o644)
        },
    );
    let Err(audit::Carries::Unactivatable { path, why }) =
        audit::fit_to_ship(&Rootfs::seeded(entries).expect("a tree the image can hold"))
    else {
        panic!("a hard link read as the file it is");
    };
    assert_eq!(
        path,
        "/usr/share/dbus-1/system-services/org.example.Helped.service"
    );
    assert!(
        why.contains("so org.example.Helped could be started only"),
        "{why}"
    );
    // A directory of a service file's name, and a symbolic link to nothing:
    // neither is a file the bus reads. Then a symbolic link to the helper's.
    let mut image = Rootfs::seeded(directories).expect("a tree the image can hold");
    image
        .put(
            &format!("/{services}/org.example.Directory.service"),
            Entry::directory(0o755),
        )
        .expect("a directory of the name");
    image
        .link(
            &format!("/{services}/org.example.Gone.service"),
            "/usr/lib/gone/bus",
        )
        .expect("a link to nothing");
    assert!(audit::fit_to_ship(&image).is_ok());
    image
        .write("/usr/lib/helped/bus", only_the_helper.as_bytes(), 0o644)
        .expect("the file");
    image
        .link(
            &format!("/{services}/org.example.Helped.service"),
            "../../../lib/helped/bus",
        )
        .expect("a link to it");
    let Err(audit::Carries::Unactivatable { why, .. }) = audit::fit_to_ship(&image) else {
        panic!("a symbolic link read as the file it names");
    };
    assert!(
        why.contains("so org.example.Helped could be started only"),
        "{why}"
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
    use atomos_modulekit::module::{Legacy, Module};
    use atomos_modulekit::registry::Registry;
    use atomos_modulekit::sources::Sources;
    use atomos_modulekit::step::Step;

    #[derive(Debug)]
    struct Impatient;

    impl Module for Impatient {
        fn id(&self) -> atomos_modulekit::module::ModuleId {
            atomos_modulekit::module::ModuleId::new("impatient")
        }

        fn legacy(&self) -> Option<&dyn Legacy> {
            Some(self)
        }
    }

    impl Legacy for Impatient {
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
        atomos_modulekit::registry::Derived::new([1; 32], false)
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

/// Verifies: REQ-IMAGE-345, M0.472 (one reader of what a timer or socket
/// starts). Technique: fault injection -- what a package's timer or socket
/// starts said by a drop-in of the machine's, or with spaces around its
/// `=`, as systemd reads it; the package's service it then starts lacks its
/// program. Oracle: systemd.unit(5) (drop-ins, and the machine's directory
/// before the package's) and systemd.syntax(7) (spaces around `=`).
#[test]
fn what_a_package_s_timer_or_socket_starts_is_read_as_systemd_loads_it() {
    let started = |trigger: &str, says: &str, drop_in: Option<&str>, service: &str| {
        let mut tree = starting(&[]);
        for (path, text) in [
            (format!("{SHIPPED}/{trigger}"), says.to_owned()),
            (
                format!("{SHIPPED}/{service}"),
                "[Service]\nExecStart=/usr/sbin/gone\n".to_owned(),
            ),
        ] {
            tree.put(&path, Entry::file(text, 0o644)).expect("shipped");
        }
        if let Some(text) = drop_in {
            tree.put(
                &format!("{WRITTEN}/{trigger}.d/50-machine.conf"),
                Entry::file(text, 0o644),
            )
            .expect("written");
        }
        tree.put(
            &format!("{WRITTEN}/x.target.wants"),
            Entry::directory(0o755),
        )
        .expect("made");
        tree.link(
            &format!("{WRITTEN}/x.target.wants/{trigger}"),
            &format!("{SHIPPED}/{trigger}"),
        )
        .expect("linked");
        match audit::fit_to_ship(&tree) {
            Err(audit::Carries::Unstartable { unit, .. }) => Some(unit),
            Ok(()) => None,
            Err(other) => panic!("refused for something else: {}", atomos_error::said(&other)),
        }
    };
    for (trigger, says, drop_in, service) in [
        (
            "each.socket",
            "[Socket]\nListenStream=2\n",
            Some("[Socket]\nAccept=yes\n"),
            "each@.service",
        ),
        (
            "tick.timer",
            "[Timer]\nOnCalendar=daily\n",
            Some("[Timer]\nUnit=work.service\n"),
            "work.service",
        ),
        (
            "tock.timer",
            "[Timer]\nOnCalendar=daily\nUnit = labour.service\n",
            None,
            "labour.service",
        ),
    ] {
        assert_eq!(
            started(trigger, says, drop_in, service),
            Some(format!("{SHIPPED}/{service}")),
            "{trigger}"
        );
    }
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

/// Verifies: REQ-ENGINE-5. Technique: partition. Oracle: specification.
#[test]
fn a_service_that_starts_a_program_round_the_image_s_links_is_refused_naming_them() {
    // By its path, and by its name in a directory systemd searches.
    for line in ["ExecStart=/usr/bin/round", "ExecStart=round"] {
        let mut tree = starting(&[("round.service", &format!("[Service]\n{line}\n"))]);
        tree.link("/usr/bin/round", "/usr/bin/round")
            .expect("a link to itself");
        let Err(audit::Carries::Unresolvable { unit, program, why }) = audit::fit_to_ship(&tree)
        else {
            panic!("{line}: not refused for the links");
        };
        assert_eq!(unit, "/etc/systemd/system/round.service");
        assert_eq!(program, line.trim_start_matches("ExecStart="));
        assert!(
            matches!(why.as_ref(), Unresolvable::Loop { links, .. } if links.len() == 41),
            "{why:?}"
        );
        let said = atomos_error::said(why.as_ref());
        assert!(said.contains("/usr/bin/round -> /usr/bin/round"), "{said}");
    }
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

/// Verifies: REQ-BUILD-711. Technique: partition, one class per rule a
/// path answers by itself. Oracle: specification (the audit's rules, asked
/// of what the stage of the image's caches lays once the package tooling,
/// whose database a rule reads, is out).
#[test]
fn what_is_laid_after_the_audit_answers_the_rules_a_path_answers_by_itself() {
    let laid = |paths: &[&str]| -> std::collections::BTreeSet<String> {
        paths.iter().map(|path| (*path).to_owned()).collect()
    };
    // A cache of root's or the image's own accounts, readable by all; a
    // path laid and taken away again answers nothing.
    for owner in [Owner::ROOT, Owner::user(100, 101)] {
        let image = accounted(
            "etc/ld.so.cache",
            Entry::file("cache", 0o644).owned_by(owner),
        );
        let asked = laid(&["etc/ld.so.cache", "var/cache/ldconfig/aux-cache"]);
        assert!(audit::laid_after_fits(&image, &asked).is_ok(), "{owner:?}");
    }
    let refused = |path: &str, entry: Entry| {
        audit::laid_after_fits(&accounted(path, entry), &laid(&[path])).expect_err(path)
    };
    assert!(matches!(
        refused("etc/ld.so.cache", Entry::file("cache", 0o666)),
        audit::Carries::Writable { path, mode: 0o666 } if path == "/etc/ld.so.cache"
    ));
    assert!(matches!(
        refused(
            "etc/ld.so.cache",
            Entry::file("cache", 0o644).owned_by(Owner::user(100, 4242))
        ),
        audit::Carries::Unowned { path, what: "group", id: 4242, .. } if path == "/etc/ld.so.cache"
    ));
    assert!(matches!(
        refused(
            "usr/share/mime/key",
            Entry::file("-----BEGIN PRIVATE KEY-----\nMII\n", 0o644)
        ),
        audit::Carries::Secret { path } if path == "/usr/share/mime/key"
    ));
    assert!(matches!(
        refused("etc/machine-id", Entry::file("0123456789abcdef\n", 0o444)),
        audit::Carries::Identity { path, .. } if path == "/etc/machine-id"
    ));
    assert!(matches!(
        refused("etc/ld.so.cache", Entry::file("cache", 0o4755)),
        audit::Carries::RaisesPrivilege { path, .. } if path == "/etc/ld.so.cache"
    ));
    let mut capable = Entry::file("cache", 0o755);
    capable
        .xattrs
        .insert("security.capability".to_owned(), b"caps".to_vec());
    assert!(matches!(
        refused("usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/loaders.cache", capable),
        audit::Carries::RaisesPrivilege { path, .. }
            if path == "/usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0/loaders.cache"
    ));
    // What the stage did not lay is not asked again: the audit before it
    // asked it of the whole tree.
    let unlaid = accounted("etc/ld.so.cache", Entry::file("cache", 0o666));
    assert!(audit::laid_after_fits(&unlaid, &laid(&["etc/.updated"])).is_ok());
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

/// Verifies: REQ-SEC-22. Technique: partition. Oracle: specification.
///
/// OpenSSH's own directory of `sshd`'s configuration, which atomos's whole
/// `sshd_config` includes first: a file a package drops there is refused,
/// the package named; a file no package lists and a link there too; the
/// directory empty, the file atomos writes and the client's own directory
/// are not.
#[test]
fn a_part_of_sshd_s_configuration_atomos_did_not_write_is_refused() {
    let image = |files: &[(&str, &str)]| {
        let mut entries = std::collections::BTreeMap::new();
        for directory in [
            "etc",
            "etc/ssh",
            "etc/ssh/sshd_config.d",
            "etc/ssh/ssh_config.d",
        ] {
            entries.insert(directory.to_owned(), Entry::directory(0o755));
        }
        for directory in ["var", "var/lib", "var/lib/dpkg", "var/lib/dpkg/info"] {
            entries.insert(directory.to_owned(), Entry::directory(0o755));
        }
        for (path, contents) in files {
            entries.insert((*path).to_owned(), Entry::file(*contents, 0o644));
        }
        Rootfs::seeded(entries).expect("a tree the image can hold")
    };
    // The breaker: a package that drops one. Beside its list, what else
    // dpkg keeps there and is no list of files -- a package's sums, which
    // name the path too, and a link where a list would be -- names nobody,
    // and a list naming a longer name is not the package.
    let dropped = "etc/ssh/sshd_config.d/50-cloud.conf";
    let mut broken = image(&[
        (
            "var/lib/dpkg/info/aaa.list",
            "/.\n/etc\n/etc/ssh/sshd_config.d/50-cloudy.conf\n",
        ),
        (
            "var/lib/dpkg/info/before.md5sums",
            "/etc/ssh/sshd_config.d/50-cloud.conf\n",
        ),
        (
            "var/lib/dpkg/info/cloud-ssh.list",
            "/.\n/etc/ssh/sshd_config.d\n/etc/ssh/sshd_config.d/50-cloud.conf\n",
        ),
        (dropped, "PasswordAuthentication yes\n"),
    ]);
    broken
        .link("/var/lib/dpkg/info/before.list", "cloud-ssh.list")
        .expect("a link");
    let Err(carries) = audit::fit_to_ship(&broken) else {
        panic!("a package's file in sshd_config.d");
    };
    let said = atomos_error::said(&carries);
    assert!(
        said.starts_with(
            "\"/etc/ssh/sshd_config.d/50-cloud.conf\" in the finished image is a part of sshd's \
             configuration atomos did not write (shipped by cloud-ssh)"
        ) && said.contains("sshd takes the first value it reads"),
        "{said}"
    );
    // One nobody lists.
    let Err(carries) = audit::fit_to_ship(&image(&[(
        "etc/ssh/sshd_config.d/00-mine.conf",
        "PubkeyAcceptedAlgorithms +rsa-sha2-512\n",
    )])) else {
        panic!("a copy in sshd_config.d");
    };
    let said = atomos_error::said(&carries);
    assert!(said.contains("(no package ships it)"), "{said}");
    // A link there is as much a file sshd reads.
    let mut linked = image(&[]);
    linked
        .link("/etc/ssh/sshd_config.d/10-there.conf", "/srv/there.conf")
        .expect("a link");
    assert!(
        matches!(
            audit::fit_to_ship(&linked),
            Err(audit::Carries::OverSshd { ref path, .. }) if path == "/etc/ssh/sshd_config.d/10-there.conf"
        ),
        "a link"
    );
    // What is fit: the directory empty, as Debian ships it, the file atomos
    // writes, and the client's own directory, which sshd does not read.
    assert!(
        audit::fit_to_ship(&image(&[
            ("etc/ssh/sshd_config", "DenyUsers *\n"),
            (
                "etc/ssh/ssh_config.d/20-systemd-ssh-proxy.conf",
                "Host .host\n"
            ),
        ]))
        .is_ok()
    );
}

// --- the consoles (D-20261226-1715) -----------------------------------------

/// systemd's own units that hold a terminal, as Debian's `systemd` 257.13
/// ships each, cut to what the rule reads: what every image systemd starts
/// has.
fn systemd_s_consoles() -> Vec<(String, &'static str)> {
    vec![
        (
            format!("{SHIPPED}/emergency.service"),
            "[Service]\nExecStart=-/usr/lib/systemd/systemd-sulogin-shell emergency\n\
             StandardInput=tty-force\nStandardOutput=inherit\n",
        ),
        (
            format!("{SHIPPED}/rescue.service"),
            "[Service]\nExecStart=-/usr/lib/systemd/systemd-sulogin-shell rescue\n\
             StandardInput=tty-force\n",
        ),
        (
            format!("{SHIPPED}/systemd-ask-password-console.service"),
            "[Service]\nExecStart=systemd-tty-ask-password-agent --watch --console\n",
        ),
        ("/usr/lib/systemd/systemd".to_owned(), "\u{7f}ELF"),
    ]
}

/// What the consoles' rule says of systemd's consoles and `files` beside
/// them: `None` where it holds, the unit it names where it does not.
fn console_beside(files: &[(&str, &str)]) -> Option<String> {
    let systemd = systemd_s_consoles();
    let all: Vec<(&str, &str)> = systemd
        .iter()
        .map(|(path, contents)| (path.as_str(), *contents))
        .chain(files.iter().copied())
        .collect();
    match audit::every_console_is_declared(&unit_files(&all)) {
        Ok(()) => None,
        Err(audit::Carries::Undeclared { unit } | audit::Carries::ConsoleChanged { unit, .. }) => {
            Some(unit)
        }
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

/// Verifies: REQ-LOGIN-169. Technique: equivalence partitioning of the
/// units that hold a terminal -- systemd's declared ones, the keyring's
/// password agent on the serial line, a session the unit builder writes, and
/// each of systemd 257's text logins, a login of another program's and a
/// session outside the machine's own directory as the breakers. Oracle:
/// D-20261226-1715 -- no text login on any console -- and systemd.exec(5),
/// what holds a terminal.
#[test]
fn every_unit_that_holds_a_terminal_is_a_declared_console_and_a_login_is_refused() {
    // The declared set alone holds, and with the keyring's agent on the
    // serial line and a kiosk's session the unit builder wrote.
    assert_eq!(console_beside(&[]), None);
    let agent = format!("{WRITTEN}/atomos-ask-password-serial.service");
    let session = format!("{WRITTEN}/atomos-kiosk.service");
    let session_says = "[Service]\nPAMName=atomos-kiosk\nTTYPath=/dev/tty1\n\
                        StandardInput=tty-fail\nStandardOutput=journal\n";
    assert_eq!(
        console_beside(&[
            (
                &agent,
                "[Service]\nExecStart=/usr/bin/systemd-tty-ask-password-agent --watch \
                 --console=/dev/ttyS0\n",
            ),
            (&session, session_says),
        ]),
        None
    );
    // A masked login is none: systemd loads nothing of it.
    let masked_getty = format!("{SHIPPED}/getty@.service");
    let mut image = unit_files(&[(
        &masked_getty,
        "[Service]\nExecStart=-/sbin/agetty -o '-- \\\\u' --noreset - $TERM\n\
         TTYPath=/dev/%I\nStandardInput=tty\n",
    )]);
    image
        .link("/etc/systemd/system/getty@.service", "/dev/null")
        .expect("masked");
    assert!(audit::every_console_is_declared(&image).is_ok());
    // The breakers: each of systemd's text logins as Debian ships it, a
    // login of another program's, an undeclared unit whose program opens
    // the console, and a session outside the machine's own directory or on
    // no virtual terminal.
    for (path, contents) in [
        (
            format!("{SHIPPED}/getty@.service"),
            "[Service]\nExecStart=-/sbin/agetty -o '-- \\\\u' --noreset --noclear - ${TERM}\n\
             TTYPath=/dev/%I\nStandardInput=tty\nStandardOutput=tty\n",
        ),
        (
            format!("{SHIPPED}/serial-getty@.service"),
            "[Service]\nExecStart=-/sbin/agetty -o '-- \\\\u' --noreset --noclear \
             --keep-baud 115200,57600,38400,9600 - ${TERM}\nTTYPath=/dev/%I\n",
        ),
        (
            format!("{SHIPPED}/console-getty.service"),
            "[Service]\nExecStart=-/sbin/agetty -o '-- \\\\u' --noreset --noclear \
             --keep-baud 115200,57600,38400,9600 - ${TERM}\nStandardInput=tty\n",
        ),
        (
            format!("{WRITTEN}/a-login.service"),
            "[Service]\nExecStart=/usr/bin/login\nStandardInput=tty-force\n",
        ),
        (
            format!("{WRITTEN}/an-agent.service"),
            "[Service]\nExecStart=/usr/bin/systemd-tty-ask-password-agent --console=/dev/hvc0\n",
        ),
        (
            format!("{SHIPPED}/an-agetty-by-its-argument.service"),
            "[Service]\nExecStart=-/sbin/agetty -L 115200 ttyS0 vt100\n",
        ),
        (
            format!("{SHIPPED}/an-agetty-by-its-path.service"),
            "[Service]\nExecStart=-/sbin/agetty -L 115200 /dev/hvc0 vt100\n",
        ),
        (
            format!("{SHIPPED}/a-line-as-its-input.service"),
            "[Service]\nExecStart=/usr/bin/a-shell\nStandardInput=file:/dev/ttyS0\n",
        ),
        (
            format!("{SHIPPED}/the-console-as-its-output.service"),
            "[Service]\nExecStart=/usr/bin/a-prompt\nStandardOutput=append:/dev/console\n",
        ),
        (
            format!("{SHIPPED}/a-terminal-as-its-output.service"),
            "[Service]\nExecStart=/usr/bin/a-prompt\nStandardOutput=tty\n",
        ),
        (
            format!("{SHIPPED}/a-terminal-as-its-errors.service"),
            "[Service]\nExecStart=/usr/bin/a-prompt\nStandardError=tty\n",
        ),
    ] {
        assert_eq!(
            console_beside(&[(&path, contents)]),
            Some(path.clone()),
            "{path}"
        );
    }
}

/// Verifies: REQ-LOGIN-169. Technique: equivalence partitioning of the
/// units shaped as a session the unit builder writes -- one of another name
/// as the builder's are shaped, one of the builder's names lacking each of
/// a session's marks in turn, and a compositor's held by no holder of its
/// own. Oracle:
/// `atomos_config::expectations::CONSOLE_SESSIONS`, the units the builder
/// writes a session for and no other, and systemd.exec(5).
#[test]
fn a_session_on_a_console_is_one_of_the_builder_s_by_name_and_by_shape() {
    for (path, contents) in [
        // A unit of another name in the machine's own directory, shaped
        // exactly as the builder's sessions are: a root shell on a console,
        // which no module may write as a session.
        (
            format!("{WRITTEN}/atomos-shell.service"),
            "[Service]\nUser=root\nExecStart=/bin/bash\nPAMName=login\nTTYPath=/dev/tty2\n\
             StandardInput=tty-fail\nStandardOutput=journal\n",
        ),
        // One of the builder's session units by name, each lacking one of
        // a session's marks in turn: no PAM, its terminal taken by force,
        // outside the machine's own directory, on a serial line.
        (
            format!("{WRITTEN}/atomos-desktop.service"),
            "[Service]\nTTYPath=/dev/tty2\nStandardInput=tty-fail\n",
        ),
        (
            format!("{WRITTEN}/atomos-kiosk.service"),
            "[Service]\nPAMName=login\nTTYPath=/dev/tty2\nStandardInput=tty-force\n",
        ),
        (
            format!("{SHIPPED}/atomos-kiosk.service"),
            "[Service]\nPAMName=login\nTTYPath=/dev/tty2\nStandardInput=tty-fail\n",
        ),
        (
            format!("{WRITTEN}/atomos-desktop.service"),
            "[Service]\nPAMName=login\nTTYPath=/dev/ttyS0\nStandardInput=tty-fail\n",
        ),
        // A compositor's session, whose console no holder holds for it: bound
        // to none, or to another unit's holder.
        (
            format!("{WRITTEN}/atomos-desktop.service"),
            "[Service]\nPAMName=login\nTTYPath=/dev/tty1\n",
        ),
        (
            format!("{WRITTEN}/atomos-desktop.service"),
            "[Unit]\nBindsTo=atomos-kiosk-console.service\n\
             [Service]\nPAMName=login\nTTYPath=/dev/tty1\n",
        ),
        // Bound to its own holder, and still taking the terminal itself.
        (
            format!("{WRITTEN}/atomos-desktop.service"),
            "[Unit]\nBindsTo=atomos-desktop-console.service\n\
             [Service]\nPAMName=login\nTTYPath=/dev/tty1\nStandardInput=tty\n",
        ),
    ] {
        assert_eq!(
            console_beside(&[(&path, contents)]),
            Some(path.clone()),
            "{path}"
        );
    }
    // Each of the builder's names, as the builder writes it, is one: a
    // session that holds its console, and a compositor's whose console its
    // holder holds for it (decision 0293, rule 2).
    // The login screen's is held to more, below.
    for unit in atomos_config::expectations::CONSOLE_SESSIONS
        .iter()
        .filter(|session| session.kind != atomos_config::expectations::SessionKind::Greeter)
        .map(|session| session.unit)
    {
        let path = format!("{WRITTEN}/{unit}");
        assert_eq!(
            console_beside(&[(
                &path,
                "[Service]\nPAMName=atomos-kiosk\nTTYPath=/dev/tty1\nStandardInput=tty-fail\n",
            )]),
            None,
            "{path}"
        );
        let held = format!(
            "[Unit]\nBindsTo={}\n[Service]\nPAMName=atomos-kiosk\nTTYPath=/dev/tty1\n\
             StandardOutput=journal\n",
            unit.replace(".service", "-console.service")
        );
        assert_eq!(console_beside(&[(&path, held.as_str())]), None, "{path}");
    }
}

/// Verifies: REQ-LOGIN-169, and the coordinator's ruling of 2026-12-27 on
/// D-20261226-1715: the login screen's session holds its console only
/// while it logs nobody in. Technique: equivalence partitioning of the
/// session -- as the desktop module writes it, and each of what would let
/// it log somebody in as the breakers: another class, another program, an
/// account with a shell, root, an account the image lacks, a PAM service
/// that authenticates or includes another, or one the image lacks. Oracle: `pam_systemd(8)` for the
/// class, pam.conf(5) for `auth` and `@include`, passwd(5) and nologin(8)
/// for the account.
#[test]
fn the_login_screen_s_session_holds_its_console_only_while_it_logs_nobody_in() {
    use atomos_config::expectations::{GREETER_SESSION_RUNS, GREETER_SESSION_UNIT};

    let session = format!("{WRITTEN}/{GREETER_SESSION_UNIT}");
    let unit = |environment: &str, runs: &str, user: &str| {
        format!(
            "[Unit]\nBindsTo=atomos-greeter-session-console.service\n[Service]\n\
             ExecStart={runs}\nUser={user}\nPAMName=atomos-greeter\nTTYPath=/dev/tty1\n\
             Environment={environment}\nStandardOutput=journal\n"
        )
    };
    let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                  atomos-greeter:x:990:990::/nonexistent:/usr/sbin/nologin\n\
                  ada:x:1000:1000::/home/ada:/bin/bash\n";
    let pam = "account  required  pam_unix.so\nsession  required  pam_unix.so\n\
               session  required  pam_systemd.so\n";
    let runs = GREETER_SESSION_RUNS.join(" ");
    let class = "XDG_SESSION_CLASS=greeter";
    let judged = |unit: &str, passwd: &str, pam: &str| {
        let systemd = systemd_s_consoles();
        let all: Vec<(&str, &str)> = systemd
            .iter()
            .map(|(path, contents)| (path.as_str(), *contents))
            .chain([
                (session.as_str(), unit),
                ("/etc/passwd", passwd),
                ("/etc/pam.d/atomos-greeter", pam),
            ])
            .collect();
        match audit::every_console_is_declared(&unit_files(&all)) {
            Ok(()) => None,
            Err(audit::Carries::GreeterLogsIn { unit, why }) => {
                assert_eq!(unit, session);
                Some(why)
            }
            Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
        }
    };
    assert_eq!(
        judged(&unit(class, &runs, "atomos-greeter"), passwd, pam),
        None
    );
    let breakers = [
        (
            unit("XDG_SESSION_CLASS=user", &runs, "atomos-greeter"),
            passwd,
            pam,
            "class",
        ),
        (
            unit(class, &format!("{runs} --and-a-shell"), "atomos-greeter"),
            passwd,
            pam,
            "alone",
        ),
        (unit(class, &runs, "ada"), passwd, pam, "shell"),
        (unit(class, &runs, "root"), passwd, pam, "root"),
        (
            unit(class, &runs, "nobody-here"),
            passwd,
            pam,
            "not in /etc/passwd",
        ),
        (
            unit(class, &runs, "atomos-greeter"),
            passwd,
            "auth  required  pam_unix.so\naccount  required  pam_unix.so\n",
            "authenticate nobody",
        ),
        (
            unit(class, &runs, "atomos-greeter"),
            passwd,
            "@include common-auth\nsession  required  pam_systemd.so\n",
            "@include",
        ),
        (
            unit(class, &runs, "atomos-greeter")
                .replace("PAMName=atomos-greeter", "PAMName=atomos-elsewhere"),
            passwd,
            pam,
            "/etc/pam.d/atomos-elsewhere is no file",
        ),
    ];
    for (unit, passwd, pam, said) in &breakers {
        let why = judged(unit, passwd, pam).unwrap_or_else(|| panic!("held: {unit}\n{pam}"));
        assert!(why.contains(said), "{said:?} in {why}");
    }
}

/// Verifies: REQ-LOGIN-169. Technique: equivalence partitioning of a
/// session's console holder -- as the unit builder writes it, and running
/// another program. Oracle: `atomos_config::expectations::CONSOLES`, which
/// declares each holder and what it runs (decision 0293, rule 2).
#[test]
fn a_session_s_console_holder_is_declared_by_what_it_runs() {
    let runs = atomos_config::expectations::CONSOLE_HOLDER_RUNS.join(" ");
    for unit in [
        "atomos-kiosk-console.service",
        "atomos-desktop-console.service",
        "atomos-greeter-session-console.service",
    ] {
        let path = format!("{WRITTEN}/{unit}");
        let held = format!(
            "[Service]\nExecStart={runs}\nUser=root\nTTYPath=/dev/tty1\nStandardInput=tty-fail\n"
        );
        assert_eq!(console_beside(&[(&path, held.as_str())]), None, "{path}");
        // The same unit running a shell on the console is refused.
        let shell = "[Service]\nExecStart=/bin/bash\nUser=root\nTTYPath=/dev/tty1\n\
                     StandardInput=tty-fail\n";
        assert_eq!(
            console_beside(&[(&path, shell)]),
            Some(path.clone()),
            "{path}"
        );
    }
}

/// Verifies: REQ-LOGIN-169. Technique: equivalence partitioning of the
/// units that hold no terminal: a file that is no terminal's as input and
/// output, a terminal said and taken back by a later assignment, and words
/// that only begin like a terminal's name. Oracle: systemd.exec(5) -- what
/// holds a terminal -- and the kernel's devices.txt, a terminal's names.
#[test]
fn a_unit_that_holds_no_terminal_is_no_console() {
    // What holds no terminal is none: a file that is no terminal's, a
    // terminal said and taken back by an empty assignment, an argument
    // that only begins like one's name.
    for (path, contents) in [
        (
            "/usr/lib/systemd/system/a-log.service",
            "[Service]\nExecStart=/usr/bin/a-log\nStandardOutput=append:/var/log/a-log\n\
             StandardInput=file:/dev/null\n",
        ),
        (
            "/usr/lib/systemd/system/taken-back.service",
            "[Service]\nExecStart=/usr/bin/taken-back\nTTYPath=/dev/tty3\nTTYPath=\n\
             StandardInput=tty\nStandardInput=null\n",
        ),
        (
            "/usr/lib/systemd/system/a-word.service",
            "[Service]\nExecStart=/usr/bin/a-word --log-target=console ttyS hvc tty1x \
             /devices/tty0\n",
        ),
    ] {
        assert_eq!(console_beside(&[(path, contents)]), None, "{path}");
    }
}

/// Verifies: REQ-LOGIN-169. Technique: equivalence partitioning -- an image
/// systemd starts without one of its declared consoles, and a tree without
/// systemd at all. Oracle: `atomos_config::expectations::CONSOLES`, the
/// declared set the image equals.
#[test]
fn an_image_systemd_starts_has_every_console_of_systemd_s_declared() {
    let systemd = systemd_s_consoles();
    for (left_out, _) in systemd
        .iter()
        .filter(|(path, _)| path.ends_with(".service"))
    {
        let files: Vec<(&str, &str)> = systemd
            .iter()
            .filter(|(path, _)| path != left_out)
            .map(|(path, contents)| (path.as_str(), *contents))
            .collect();
        let Err(audit::Carries::ConsoleMissing { unit, carries }) =
            audit::every_console_is_declared(&unit_files(&files))
        else {
            panic!("{left_out} left out");
        };
        assert!(left_out.ends_with(unit), "{left_out}: {unit}");
        assert_ne!(carries, "");
    }
    // A tree no systemd starts is asked for none of them.
    assert!(audit::every_console_is_declared(&unit_files(&[])).is_ok());
}

#[test]
fn a_login_on_a_console_is_refused_by_the_whole_audit_saying_what_to_do() {
    let getty = format!("{SHIPPED}/serial-getty@.service");
    let Err(carries) = audit::fit_to_ship(&unit_files(&[(
        &getty,
        "[Service]\nTTYPath=/dev/%I\nStandardInput=tty\n",
    )])) else {
        panic!("a serial line's getty");
    };
    let said = carries.to_string();
    assert!(
        said.contains("/usr/lib/systemd/system/serial-getty@.service")
            && said.contains("no image has a text login on any console")
            && said.contains("D-20261226-1715")
            && said.contains("atomos_config::expectations::CONSOLES"),
        "{said}"
    );
    let Err(missing) =
        audit::fit_to_ship(&unit_files(&[("/usr/lib/systemd/systemd", "\u{7f}ELF")]))
    else {
        panic!("systemd without its consoles");
    };
    let said = missing.to_string();
    assert!(
        said.contains("has no emergency.service holding a terminal")
            && said.contains("Take it out of atomos_config::expectations::CONSOLES"),
        "{said}"
    );
}

/// Verifies: REQ-LOGIN-169. Technique: equivalence partitioning of what a
/// declared console runs -- as declared, changed by a drop-in, changed and
/// changed back by a later one, and its unit replaced in the machine's own
/// directory. Oracle: `atomos_config::expectations::CONSOLES`, each
/// console's `runs`, read as systemd.service(5) reads `ExecStart=` (an empty
/// assignment takes back what was before it).
#[test]
fn a_declared_console_runs_what_it_is_declared_to_run() {
    let emergency = format!("{SHIPPED}/emergency.service");
    let drop_in = "/usr/lib/systemd/system/emergency.service.d/10-a-shell.conf";
    let again = "/etc/systemd/system/emergency.service.d/20-back.conf";
    let shell = "[Service]\nExecStart=\nExecStart=-/bin/sh\n";
    let back = "[Service]\nExecStart=\n\
                ExecStart=-/usr/lib/systemd/systemd-sulogin-shell emergency\n";
    assert_eq!(console_beside(&[(drop_in, shell), (again, back)]), None);
    assert_eq!(console_beside(&[(drop_in, shell)]), Some(emergency.clone()));
    let replaced = "/etc/systemd/system/emergency.service";
    assert_eq!(
        console_beside(&[(
            replaced,
            "[Service]\nExecStart=-/sbin/sulogin --force\nStandardInput=tty-force\n",
        )]),
        Some(replaced.to_owned())
    );
    let Err(changed) = audit::every_console_is_declared(&unit_files(
        &systemd_s_consoles()
            .iter()
            .map(|(path, contents)| (path.as_str(), *contents))
            .chain([(drop_in, shell)])
            .collect::<Vec<_>>(),
    )) else {
        panic!("a console that runs a shell");
    };
    let said = changed.to_string();
    assert!(
        said.contains("[\"-/bin/sh\"]")
            && said.contains("systemd-sulogin-shell")
            && said.contains("D-20261226-1715"),
        "{said}"
    );
}

/// What the rule of a program's last lines says of a tree of `files`: the
/// unit, the program and the key that runs it, or nothing.
fn unattributable(files: &[(&str, &str)]) -> Option<(String, String, String)> {
    match audit::every_ending_program_keeps_its_unit(&unit_files(files)) {
        Ok(()) => None,
        Err(audit::Carries::Unattributable { unit, program, key }) => Some((unit, program, key)),
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

/// A breaker of the rule of a program's last lines: the tree's files, and
/// the unit and the key the rule names.
type Breaker<'a> = (Vec<(&'a str, String)>, &'a str, &'a str);

/// Holds each of `breakers` refused by the rule of a program's last lines,
/// naming the unit, `ours` and the key, and saying what withholds the
/// variable; and let through once a drop-in of the machine's withholds it
/// last.
fn refused_and_mended(ours: &str, breakers: &[Breaker<'_>]) {
    for (files, unit, key) in breakers {
        let tree: Vec<(&str, &str)> = files
            .iter()
            .map(|(path, contents)| (*path, contents.as_str()))
            .collect();
        assert_eq!(
            unattributable(&tree),
            Some(((*unit).to_owned(), ours.to_owned(), (*key).to_owned())),
            "{files:?}"
        );
        let refused = audit::every_ending_program_keeps_its_unit(&unit_files(&tree))
            .expect_err("refused")
            .to_string();
        assert!(
            refused.contains("UnsetEnvironment=JOURNAL_STREAM"),
            "{refused}"
        );
        assert!(refused.contains("decision 0256"), "{refused}");
        let unit_name = unit.rsplit('/').next().unwrap_or_default();
        let mend = format!("{WRITTEN}/{unit_name}.d/99-stream.conf");
        let mut mended = tree.clone();
        mended.push((&mend, "[Service]\nUnsetEnvironment=JOURNAL_STREAM\n"));
        assert_eq!(unattributable(&mended), None, "{files:?}");
    }
}

/// Verifies: REQ-IMAGE-345, M0.472. Technique: fault injection -- a
/// breaker for each way a unit's own process of atomos's ends by itself,
/// with the variable that names the stream to journald left in the unit:
/// the program of a oneshot, an instance for one connection -- its socket
/// accepting by its own file or by a drop-in --, and the variable withheld
/// and then taken back by a later drop-in. Oracle: systemd.service(5),
/// systemd.socket(5) and
/// systemd.exec(5) (`UnsetEnvironment=`, its empty assignment resetting
/// the list), and decision 0256 as amended 2026-12-26.
#[test]
fn a_unit_whose_ending_program_of_atomos_s_may_say_its_lines_natively_is_refused() {
    let ours = "/usr/lib/atomos/atomos-update";
    let oneshot = format!("{WRITTEN}/atomos-update-hardware.service");
    let template = format!("{WRITTEN}/atomos-update-report@.service");
    let socket = format!("{WRITTEN}/atomos-update-report.socket");
    let accepting = format!("{WRITTEN}/atomos-update-report.socket.d/20-accept.conf");
    let later = format!("{WRITTEN}/atomos-update-hardware.service.d/90-later.conf");
    let program = |key: &str| format!("{key}={ours} hardware\n");
    let instance = (
        template.as_str(),
        format!("[Service]\nType=simple\n{}", program("ExecStart")),
    );
    refused_and_mended(
        ours,
        &[
            (
                vec![(
                    oneshot.as_str(),
                    format!("[Service]\nType=oneshot\n{}", program("ExecStart")),
                )],
                oneshot.as_str(),
                "ExecStart",
            ),
            (
                vec![
                    instance.clone(),
                    (
                        socket.as_str(),
                        "[Socket]\nListenStream=9\nAccept=yes\n".to_owned(),
                    ),
                ],
                template.as_str(),
                "ExecStart",
            ),
            (
                vec![
                    instance.clone(),
                    (
                        socket.as_str(),
                        "[Socket]\nListenStream=9\nAccept=no\n".to_owned(),
                    ),
                    (accepting.as_str(), "[Socket]\nAccept=yes\n".to_owned()),
                ],
                template.as_str(),
                "ExecStart",
            ),
            (
                vec![
                    (
                        oneshot.as_str(),
                        format!(
                            "[Service]\nType=oneshot\nUnsetEnvironment=JOURNAL_STREAM\n{}",
                            program("ExecStart")
                        ),
                    ),
                    (later.as_str(), "[Service]\nUnsetEnvironment=\n".to_owned()),
                ],
                oneshot.as_str(),
                "ExecStart",
            ),
        ],
    );
}

/// Verifies: REQ-IMAGE-345, M0.472. Technique: fault injection -- a
/// breaker for each key a command beside a serving program is run by, each
/// alone: what decides whether it runs, before it, after its start, its
/// reload, its stop and after its stop (systemd.service(5), "Command
/// lines"; `ExecStopPre` is a socket's, whose commands the rule does not
/// read). Oracle: systemd.exec(5) -- one environment for every process of
/// the unit -- and decision 0256 as amended 2026-12-26.
#[test]
fn a_command_of_atomos_s_beside_a_serving_program_is_refused_by_every_key() {
    let ours = "/usr/lib/atomos/atomos-ingress";
    let serving = format!("{WRITTEN}/atomos-ingress-clients.service");
    let keys = [
        "ExecCondition",
        "ExecStartPre",
        "ExecStartPost",
        "ExecReload",
        "ExecStop",
        "ExecStopPost",
    ];
    let breakers: Vec<Breaker<'_>> = keys
        .iter()
        .map(|key| {
            (
                vec![(
                    serving.as_str(),
                    format!(
                        "[Service]\nType=notify\nExecStart=/usr/bin/worker serve\n{key}={ours} unload\n"
                    ),
                )],
                serving.as_str(),
                *key,
            )
        })
        .collect();
    refused_and_mended(ours, &breakers);
}

/// Verifies: REQ-IMAGE-345, M0.472. Technique: fault injection -- a
/// breaker for each way another unit makes a process of atomos's one that
/// ends: a timer that starts the service by its own name or by `Unit=` --
/// in its file or in a drop-in --, and a package's oneshot under a drop-in
/// of the machine's that adds the command. Oracle: systemd.timer(5),
/// systemd.unit(5) (drop-ins) and decision 0256 as amended 2026-12-26.
#[test]
fn a_unit_another_unit_makes_one_that_ends_is_refused_with_the_variable_left() {
    let ours = "/usr/lib/atomos/atomos-update";
    let fetching = format!("{WRITTEN}/atomos-feeds.service");
    let its_timer = format!("{WRITTEN}/atomos-feeds.timer");
    let another = format!("{SHIPPED}/atomos-fetch-now.timer");
    let naming = format!("{WRITTEN}/atomos-fetch-now.timer.d/20-unit.conf");
    let packaged = format!("{SHIPPED}/sshd-keygen.service");
    let drop_in = format!("{WRITTEN}/sshd-keygen.service.d/20-atomos.conf");
    let program = |key: &str| format!("{key}={ours} hardware\n");
    let fetcher = (
        fetching.as_str(),
        format!("[Service]\nType=exec\n{}", program("ExecStart")),
    );
    refused_and_mended(
        ours,
        &[
            (
                vec![
                    fetcher.clone(),
                    (its_timer.as_str(), "[Timer]\nOnCalendar=daily\n".to_owned()),
                ],
                fetching.as_str(),
                "ExecStart",
            ),
            (
                vec![
                    fetcher.clone(),
                    (
                        another.as_str(),
                        "[Timer]\nOnCalendar=daily\nUnit = atomos-feeds.service\n".to_owned(),
                    ),
                ],
                fetching.as_str(),
                "ExecStart",
            ),
            (
                vec![
                    fetcher.clone(),
                    (
                        another.as_str(),
                        "[Timer]\nOnCalendar=daily\nUnit=atomos-fetch-now.service\n".to_owned(),
                    ),
                    (
                        naming.as_str(),
                        "[Timer]\nUnit=atomos-feeds.service\n".to_owned(),
                    ),
                ],
                fetching.as_str(),
                "ExecStart",
            ),
            (
                vec![
                    (
                        packaged.as_str(),
                        "[Service]\nType=oneshot\nExecStart=/usr/bin/ssh-keygen -A\n".to_owned(),
                    ),
                    (
                        drop_in.as_str(),
                        format!("[Service]\n{}", program("ExecStartPost")),
                    ),
                ],
                packaged.as_str(),
                "ExecStartPost",
            ),
        ],
    );
}

/// Verifies: REQ-IMAGE-345, M0.472. Technique: equivalence partitioning
/// over what the rule passes: a serving program of atomos's, which says
/// its entries natively with their fields; a oneshot of a program not
/// atomos's; a template whose socket does not accept, and a command a
/// later drop-in takes back. Oracle: systemd.service(5) (an empty
/// `ExecStart=` resets the list) and systemd.socket(5) (`Accept=no` hands
/// every connection to one service).
#[test]
fn a_unit_whose_programs_of_atomos_s_serve_or_whose_ending_programs_are_another_s_passes() {
    let ours = "/usr/lib/atomos/atomos-node";
    let serving = format!("{WRITTEN}/atomos-node.service");
    let foreign = format!("{WRITTEN}/atomos-zfs-arc.service");
    let template = format!("{WRITTEN}/atomos-thing@.service");
    let socket = format!("{WRITTEN}/atomos-thing.socket");
    let packaged = format!("{SHIPPED}/console-setup.service");
    let drop_in = format!("{WRITTEN}/console-setup.service.d/20-atomos.conf");
    for tree in [
        vec![(
            serving.as_str(),
            format!("[Service]\nType=notify\nExecStart={ours} serve\n"),
        )],
        vec![(
            foreign.as_str(),
            "[Service]\nType=oneshot\nExecStart=/usr/sbin/zpool status\n".to_owned(),
        )],
        vec![
            (
                template.as_str(),
                format!("[Service]\nType=simple\nExecStart={ours} serve\n"),
            ),
            (
                socket.as_str(),
                "[Socket]\nListenStream=9\nAccept=no\n".to_owned(),
            ),
        ],
        vec![
            (
                packaged.as_str(),
                format!("[Service]\nType=oneshot\nExecStart={ours} serve\n"),
            ),
            (
                drop_in.as_str(),
                "[Service]\nExecStart=\nExecStart=/bin/setupcon --save\n".to_owned(),
            ),
        ],
    ] {
        let files: Vec<(&str, &str)> = tree
            .iter()
            .map(|(path, contents)| (*path, contents.as_str()))
            .collect();
        assert_eq!(unattributable(&files), None, "{tree:?}");
    }
    // A package's socket masked by the machine accepts nothing, and a
    // package's timer masked starts nothing; a link enabling a timer is no
    // timer of its own.
    let timed = format!("{WRITTEN}/atomos-thing.service");
    let mut masked = unit_files(&[
        (
            template.as_str(),
            &format!("[Service]\nType=simple\nExecStart={ours} serve\n"),
        ),
        (
            timed.as_str(),
            &format!("[Service]\nType=exec\nExecStart={ours} serve\n"),
        ),
        (
            &format!("{SHIPPED}/atomos-thing.socket"),
            "[Socket]\nListenStream=9\nAccept=yes\n",
        ),
        (
            &format!("{SHIPPED}/atomos-thing.timer"),
            "[Timer]\nOnCalendar=daily\n",
        ),
    ]);
    masked.link(&socket, "/dev/null").expect("masked");
    masked
        .link(&format!("{WRITTEN}/atomos-thing.timer"), "/dev/null")
        .expect("masked");
    masked
        .link(
            &format!("{WRITTEN}/timers.target.wants/atomos-thing.timer"),
            "../atomos-thing.timer",
        )
        .expect("enabled");
    assert!(audit::every_ending_program_keeps_its_unit(&masked).is_ok());
}

/// Verifies: REQ-IMAGE-345, M0.472. Technique: fault injection: a
/// template whose socket, a package's, accepts each connection: the
/// machine's directory is read first, the package's after it. Oracle:
/// systemd.unit(5)'s unit search path.
#[test]
fn an_instance_of_a_package_s_socket_that_accepts_is_one_that_ends() {
    let ours = "/usr/lib/atomos/atomos-update";
    let template = format!("{WRITTEN}/atomos-update-receive@.service");
    let tree = unit_files(&[
        (
            template.as_str(),
            &format!("[Service]\nType=simple\nExecStart={ours} receive\n"),
        ),
        (
            &format!("{SHIPPED}/atomos-update-receive.socket"),
            "[Socket]\nListenStream=9\nAccept=yes\n",
        ),
    ]);
    assert!(matches!(
        audit::every_ending_program_keeps_its_unit(&tree),
        Err(audit::Carries::Unattributable { unit, .. }) if unit == template
    ));
}

/// Verifies: REQ-IMAGE-345, M0.472. Technique: fault injection: the
/// oneshot of the updater, its program in the image, with the variable
/// left in it -- the build refuses the image. Oracle: decision 0256 as
/// amended 2026-12-26.
#[test]
fn a_build_refuses_an_image_whose_oneshot_of_atomos_s_may_lose_its_last_lines() {
    let ours = "/usr/lib/atomos/atomos-update";
    let unit = format!("{WRITTEN}/atomos-update-hardware.service");
    let mut image = unit_files(&[(
        unit.as_str(),
        &format!("[Service]\nType=oneshot\nPrivatePIDs=yes\nExecStart={ours} hardware\n"),
    )]);
    image.put(ours, Entry::file("", 0o755)).expect("written");
    match audit::fit_to_ship(&image) {
        Err(audit::Carries::Unattributable { unit: named, .. }) => assert_eq!(named, unit),
        other => panic!(
            "not refused as unattributable: {}",
            other
                .err()
                .map_or_else(String::new, |error| error.to_string())
        ),
    }
}
