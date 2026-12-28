// SPDX-License-Identifier: Apache-2.0

//! The buses' service files in a finished image (decisions 0228, 0325 and
//! 0342): a system bus service is started by systemd or by the activation
//! helper alone, a person's names a person's unit, and each file is read as
//! the bus reads it -- through its links, in dbus-daemon's dialect -- and
//! refused naming the file and why.

use atomos_engine::audit;
use atomos_modulekit::rootfs::{Entry, Rootfs};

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
    // A file not named for its name, one that is no service file, and one
    // dbus-daemon does not read as GLib does: each refused naming the file,
    // and a text's refusal its line and how the daemon reads it (decision
    // 0342, amended 2026-12-27: the stricter reading, the coordinator's
    // acceptance of the review's finding 3).
    for (text, said) in [
        (
            "[D-BUS Service]\nName=org.example.Other\nSystemdService=other.service\n",
            "it gives the name org.example.Other, and is not named org.example.Other.service",
        ),
        (
            "Name=org.example.Named\n",
            "it does not read as a key file in dbus-daemon's dialect: line 1: a key before any \
             group",
        ),
        (
            "[D-BUS Service]\nName=org.example.Named\n\tSystemdService=named.service\n",
            "it does not read as a key file in dbus-daemon's dialect: line 3: dbus-daemon 1.16 \
             does not read it as GLib does: it begins with a blank, and dbus-daemon passes no \
             blank over before a line",
        ),
    ] {
        let Err(audit::Carries::Unactivatable { path, why }) =
            bus_service("org.example.Named", text)
        else {
            panic!("no service file a bus reads: {text}");
        };
        assert_eq!(
            path,
            "/usr/share/dbus-1/system-services/org.example.Named.service"
        );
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
