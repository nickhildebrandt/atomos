// SPDX-License-Identifier: Apache-2.0

//! The map service of a person's user namespaces and its clients (decision
//! 0325 point 7, decision 0298 section 6; roadmap M3.306), as a machine
//! with a person carries them and one without does not: the socket every
//! account may connect to and its bounds, the template its instances run
//! from and its walls, the enforced profile and its loader, the links at
//! newuidmap(1)'s and newgidmap(1)'s names -- and nothing set-ID anywhere.

mod common;

use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::{Content, Owner, Rootfs};
use atomos_modules::idmap::{CLIENTS, CONNECTIONS, NAME, PER_PERSON, SOCKET, service};

use common::files::text;
use common::sandboxes::Nothing;

/// A machine with a person.
const A_PERSON: &str = "\
users:
  - name: ada
    service: false
";

/// A machine with a service account alone.
const A_SERVICE_ALONE: &str = "\
users:
  - name: backups
    service: true
";

/// Where the units are.
const UNITS: &str = "/etc/systemd/system";

// One person holding their share never keeps another from being served.
const _: () = assert!(PER_PERSON < CONNECTIONS);

/// The values `directive` has in `unit`, in order.
fn directive_values<'a>(unit: &'a str, directive: &str) -> Vec<&'a str> {
    let key = format!("{directive}=");
    unit.lines()
        .filter_map(|line| line.strip_prefix(key.as_str()))
        .collect()
}

/// The map service's profile `profile` held to what it grants: its two
/// capabilities and the two its kernel grants in its callers' namespaces
/// alone, its callers' processes, their maps, the namespace's file where
/// the profile attaches it, and the record of ranges.
fn profile_held(profile: &str) {
    for rule in [
        "  capability setuid,\n",
        "  capability setgid,\n",
        "  capability sys_ptrace,\n",
        "  capability sys_admin,\n",
        "  owner /proc/[0-9]*/ r,\n",
        "  owner /proc/[0-9]*/uid_map w,\n",
        "  owner /proc/[0-9]*/gid_map w,\n",
        "  owner /proc/[0-9]*/setgroups w,\n",
        "  ptrace (read),\n",
        "  /atomos-disconnected/ r,\n",
        "profile \"atomos-idmap\" flags=(attach_disconnected, \
         attach_disconnected.path=/atomos-disconnected) {\n",
        "  /etc/subuid r,\n",
    ] {
        assert!(profile.contains(rule), "{rule}{profile}");
    }
}

/// Verifies: REQ-ENV-9, REQ-ENV-10. Technique: partition -- a machine with
/// a person and one with a service account alone, each file read back.
/// Oracle: systemd.socket(5) (`Accept=yes`, `SocketMode=`,
/// `MaxConnections=`, `MaxConnectionsPerSource=` per source UID for
/// `AF_UNIX` since systemd 256, `TriggerLimitIntervalSec=0`),
/// systemd.exec(5) (`User=`, `AmbientCapabilities=`,
/// `CapabilityBoundingSet=`, `NoNewPrivileges=`, `ProtectSystem=`,
/// `PrivateNetwork=`, `RestrictAddressFamilies=`, `ProtectProc=`,
/// `ReadOnlyPaths=`, `AppArmorProfile=`), systemd.service(5)
/// (`RuntimeMaxSec=`), systemd.unit(5) (`CollectMode=`); the service's own socket
/// (`atomos_idmap_interface::SOCKET`); decision 0325, no set-ID file.
#[test]
fn a_person_s_machine_carries_the_map_service_and_its_clients_and_another_none() {
    assert_eq!(SOCKET, atomos_idmap_interface::SOCKET);
    assert_eq!(service().program.name, NAME);
    let image = common::build(A_PERSON, &Nothing);
    let socket = text(&image, &format!("{UNITS}/{NAME}.socket"));
    for (directive, value) in [
        ("ListenStream", SOCKET),
        ("Accept", "yes"),
        ("SocketMode", "0666"),
        ("MaxConnections", "16"),
        ("MaxConnectionsPerSource", "4"),
        ("TriggerLimitIntervalSec", "0"),
    ] {
        assert_eq!(
            directive_values(&socket, directive),
            [value],
            "{directive}: {socket}"
        );
    }
    assert!(image.exists(&format!("{UNITS}/sockets.target.wants/{NAME}.socket")));
    // An instance for each connection, never a service of its own.
    assert!(!image.exists(&format!("{UNITS}/{NAME}.service")));
    let unit = text(&image, &format!("{UNITS}/{NAME}@.service"));
    for (directive, value) in [
        ("User", NAME),
        ("StandardInput", "socket"),
        ("ExecStart", atomos_programs::IDMAP.path),
        ("CapabilityBoundingSet", "CAP_SETUID CAP_SETGID"),
        ("AmbientCapabilities", "CAP_SETUID CAP_SETGID"),
        ("NoNewPrivileges", "yes"),
        ("ProtectSystem", "strict"),
        ("PrivateNetwork", "yes"),
        ("RestrictAddressFamilies", "none"),
        ("ProtectProc", "invisible"),
        ("ProcSubset", "pid"),
        ("TasksMax", "1"),
        ("RuntimeMaxSec", "25s"),
        ("Restart", "no"),
        ("AppArmorProfile", NAME),
        ("CollectMode", "inactive-or-failed"),
    ] {
        assert_eq!(
            directive_values(&unit, directive),
            [value],
            "{directive}: {unit}"
        );
    }
    assert_eq!(
        directive_values(&unit, "ReadOnlyPaths"),
        ["/etc/nsswitch.conf /etc/passwd /etc/subuid /etc/subgid"],
        "{unit}"
    );
    assert_eq!(directive_values(&unit, "PrivatePIDs"), Vec::<&str>::new());
    // Its profile, enforced: loaded by its loader before an instance runs.
    let loader = format!("atomos-profile@{NAME}.service");
    assert!(
        directive_values(&unit, "Requires").contains(&loader.as_str()),
        "{unit}"
    );
    assert!(image.exists(&format!("{UNITS}/{loader}")));
    profile_held(&text(&image, &format!("/etc/apparmor.d/{NAME}")));
    // Its account, a service's.
    assert!(
        text(&image, "/etc/passwd")
            .lines()
            .any(|line| line.starts_with(&format!("{NAME}:"))),
        "the account"
    );
    // The clients' names, each a link to its program.
    for (program, link) in CLIENTS {
        let Some(Content::Symlink(target)) = image.entry(link).map(|entry| entry.content.clone())
        else {
            panic!("{link} is no link");
        };
        assert!(
            program.path.ends_with(target.trim_start_matches(".."))
                || program.path.ends_with(&format!("/{target}")),
            "{link} -> {target}, not {}",
            program.path
        );
    }
    // Nothing set-ID, nothing with a file capability: shadow's newuidmap
    // and newgidmap are not there, nor is anything else that raises one.
    for (path, entry) in image.entries() {
        assert_eq!(entry.mode & 0o6000, 0, "{path} is set-ID");
        assert!(
            !entry.xattrs.contains_key("security.capability"),
            "{path} carries a file capability"
        );
    }
}

/// Verifies: REQ-ENV-10. Technique: fault-injection -- the bound lifted
/// turns it red. Oracle: `user_namespaces(7)` (a capability the kernel
/// grants a namespace's owner holds only beneath the machine's first
/// namespace; in the first, only the bounding set's, capabilities(7)).
///
/// The profile grants `sys_ptrace` and `sys_admin` for the caller's own
/// namespaces alone: the instance unit's bounding set holds neither, so
/// the machine's first namespace gives it no trace and no administration
/// (the seccomp filter's refusal of ptrace(2) is held by
/// `atomos_idmap::confinement`'s list test).
#[test]
fn the_instance_s_bounding_set_holds_no_trace_and_no_administration() {
    let image = common::build(A_PERSON, &Nothing);
    let unit = text(&image, &format!("{UNITS}/{NAME}@.service"));
    let bounding: Vec<&str> = directive_values(&unit, "CapabilityBoundingSet")
        .into_iter()
        .flat_map(str::split_whitespace)
        .collect();
    assert!(!bounding.is_empty(), "{unit}");
    for lifted in ["CAP_SYS_PTRACE", "CAP_SYS_ADMIN"] {
        assert!(!bounding.contains(&lifted), "{lifted}: {unit}");
    }
    assert_eq!(
        directive_values(&unit, "AmbientCapabilities"),
        ["CAP_SETUID CAP_SETGID"]
    );
}

/// Verifies: REQ-ENV-9. Technique: partition -- a machine with a service
/// account alone. Oracle: decision 0325 point 7 (the service where a person
/// is).
///
/// A machine without a person carries none of the map service.
#[test]
fn a_machine_without_a_person_carries_no_map_service() {
    let bare = common::build(A_SERVICE_ALONE, &Nothing);
    for path in [
        format!("{UNITS}/{NAME}.socket"),
        format!("{UNITS}/{NAME}@.service"),
        format!("/etc/apparmor.d/{NAME}"),
        CLIENTS[0].1.to_owned(),
        CLIENTS[1].1.to_owned(),
    ] {
        assert!(!bare.exists(&path), "{path}");
    }
}

/// Verifies: REQ-ENV-9. Technique: error guessing -- a directory where
/// newuidmap(1)'s link goes. Oracle: `idmap::install`'s contract (a file
/// that could not be written is named).
///
/// A client's name another entry holds is refused, naming the link.
#[test]
fn a_client_s_name_another_entry_holds_is_refused_naming_the_link() {
    let mut image = Rootfs::new();
    image
        .directory(CLIENTS[0].1, 0o755, Owner::ROOT)
        .expect("a directory at the client's name");
    let refused = atomos_modules::idmap::install(&mut image);
    let linking = format!("linking {}", CLIENTS[0].1);
    assert!(
        matches!(&refused, Err(Error::Tree { doing, .. }) if *doing == linking),
        "{refused:?}"
    );
}
