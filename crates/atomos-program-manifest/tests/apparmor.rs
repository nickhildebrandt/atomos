// SPDX-License-Identifier: Apache-2.0

//! The `AppArmor` half of a program's walls, held to what its manifest says
//! and `apparmor.d(5)` reads (roadmap M4.9, Q-576): a manifest at the closed
//! end gives the rules every program needs and nothing else; each grant of
//! the manifest -- a directory, a path, a device, a capability, a family, a
//! mount, others' processes -- opens exactly its own rules; what a trace
//! recorded is read, executed or connected to, nothing more; a path
//! `AppArmor` would read as a pattern is quoted, one the kernel would judge
//! as another refused, naming it; and a program's class decides which part
//! of the work writes its profile. Partitions over each input,
//! the oracle the manual's meaning of each directive.

mod common;

use std::num::NonZeroU8;

use atomos_program_manifest::facts::DISCONNECTED;
use atomos_program_manifest::{
    ABI, Access, AddressFamily, Capability, Class, Command, Device, Disconnected, Enforcement,
    Exception, Grant, Handed, Kind, MACHINE_S_MOUNTS_DENIED, Mounting, Network, Observed,
    PersonBus, PersonsOwn, Pids, Preserved, Profile, ProgramManifest, Root, Rule, Screen, Session,
    Shown, Slice, SocketType, User,
};

use common::plain;

/// The profile of `program`, with nothing traced.
fn profile_of(program: &ProgramManifest) -> atomos_program_manifest::Profile {
    program
        .profile(&Handed::default(), &[])
        .expect("a sayable profile")
}

/// A file rule.
fn file(path: &str, access: Access) -> Rule {
    Rule::File {
        owner: false,
        path: path.to_owned(),
        access,
    }
}

/// The grant whose reason begins with `because`, its rules.
fn grant<'a>(profile: &'a atomos_program_manifest::Profile, because: &str) -> &'a [Rule] {
    profile
        .grants
        .iter()
        .find(|grant| grant.because.starts_with(because))
        .map_or(&[], |grant| grant.rules.as_slice())
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn a_program_that_asks_for_nothing_gets_what_every_program_needs_and_nothing_else() {
    let profile = profile_of(&plain());
    let rules: Vec<&Rule> = profile.rules().collect();
    assert_eq!(
        rules,
        [
            &file("/etc/ld.so.cache", Access::Read),
            &file("/usr/lib/x86_64-linux-gnu/**", Access::Map),
            &file("/dev/null", Access::Write),
            &file("/dev/zero", Access::Read),
            &file("/dev/full", Access::Write),
            &file("/dev/random", Access::Read),
            &file("/dev/urandom", Access::Read),
            &Rule::Network {
                family: AddressFamily::Unix,
                kind: SocketType::Stream,
            },
            &file("/tmp/", Access::Read),
            &Rule::File {
                owner: true,
                path: "/tmp/**".to_owned(),
                access: Access::Own,
            },
            &file("/var/tmp/", Access::Read),
            &Rule::File {
                owner: true,
                path: "/var/tmp/**".to_owned(),
                access: Access::Own,
            },
            &file("/dev/shm/", Access::Read),
            &Rule::File {
                owner: true,
                path: "/dev/shm/**".to_owned(),
                access: Access::Own,
            },
            &Rule::File {
                owner: true,
                path: "/proc/[0-9]*/**".to_owned(),
                access: Access::Read,
            },
            &Rule::SignalFromItsManager,
            &Rule::SignalWithin,
            &Rule::ReadBy,
        ]
    );
    // No capability, no family it may make a socket of, nothing mounted,
    // nobody else's process read.
    assert_eq!(
        grant(&profile, "RestrictAddressFamilies=none"),
        &[] as &[Rule]
    );
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn the_text_is_the_abi_and_one_profile_of_the_unit_s_name_each_rule_under_its_reason() {
    let mut program = plain().running(&["/usr/sbin/thingd", "--foreground"]);
    program.capabilities = vec![Capability::BindPrivilegedPort];
    let text = profile_of(&program).text();
    assert!(text.starts_with(&format!(
        "# The profile of the thing service, named as its unit is.\nabi <{ABI}>,\n\nprofile \
         \"thing\" {{\n"
    )));
    assert!(text.ends_with("}\n"));
    assert!(text.contains(
        "  # Its program and every command its manager runs under the profile (ExecStart= and \
         the others).\n  /usr/sbin/thingd mr,\n"
    ));
    assert!(
        text.contains(
            "  # CapabilityBoundingSet=net_bind_service\n  capability net_bind_service,\n"
        )
    );
    assert!(text.contains("  signal (send, receive) peer=\"thing\",\n"));
    assert!(text.contains("  ptrace (readby),\n"));
    // Every line inside the profile is a comment or a rule, which ends with
    // a comma.
    let inside = text
        .split_once("{\n")
        .and_then(|(_, rest)| rest.strip_suffix("}\n"))
        .expect("one profile");
    for line in inside.lines() {
        assert!(
            line.starts_with("  # ") || (line.starts_with("  ") && line.ends_with(',')),
            "{line:?}"
        );
    }
    assert_eq!(
        text.lines()
            .filter(|line| line.starts_with("profile "))
            .count(),
        1,
        "{text}"
    );
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn every_program_its_manager_runs_is_mapped_once_and_none_executed_by_the_profile() {
    let mut program = plain();
    program.commands = vec![
        Command::of(&["/bin/sh", "-c", "zpool import tank"]),
        Command::of(&["/usr/bin/mkdir", "/run/thing"]).may_fail(),
    ];
    program.start_before = vec![vec!["/usr/bin/mkdir".to_owned(), "-p".to_owned()]];
    program.stop_after = vec![vec!["/usr/bin/rm".to_owned()]];
    program.reload = vec!["/usr/bin/kill".to_owned(), "-HUP".to_owned()];
    let profile = profile_of(&program);
    // Each as the manifest names it, once, in order.
    assert_eq!(
        grant(&profile, "Its program and every command"),
        [
            file("/bin/sh", Access::Map),
            file("/usr/bin/kill", Access::Map),
            file("/usr/bin/mkdir", Access::Map),
            file("/usr/bin/rm", Access::Map),
        ]
    );
    assert!(
        profile.rules().all(|rule| !matches!(
            rule,
            Rule::File { access, .. } if access.executes()
        )),
        "nothing traced, nothing executed"
    );
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn a_user_of_the_moment_s_state_is_under_var_lib_private_and_an_account_s_under_var_lib() {
    let mut program = plain();
    program.directories.state = vec!["thing".to_owned()];
    program.directories.runtime = vec!["thing".to_owned()];
    program.directories.configuration = vec!["thing".to_owned()];
    let dynamic = profile_of(&program);
    assert_eq!(
        grant(&dynamic, "StateDirectory=thing"),
        [
            file("/var/lib/private/thing/", Access::Own),
            file("/var/lib/private/thing/**", Access::Own),
        ]
    );
    assert_eq!(
        grant(&dynamic, "RuntimeDirectory=thing"),
        [
            file("/run/thing/", Access::Own),
            file("/run/thing/**", Access::Own),
        ]
    );
    assert_eq!(
        grant(&dynamic, "ConfigurationDirectory=thing"),
        [
            file("/etc/thing/", Access::Read),
            file("/etc/thing/**", Access::Read),
        ]
    );
    // A runtime directory that outlives a run of a user of the moment is
    // under /run/private, as its state is (systemd's
    // `exec_directory_is_private`); one gone with each run is where it is.
    for (preserved, root) in [
        (Preserved::Restart, "/run/private/thing"),
        (Preserved::Yes, "/run/private/thing"),
        (Preserved::No, "/run/thing"),
    ] {
        program.directories.runtime_preserved = preserved;
        assert_eq!(
            grant(&profile_of(&program), "RuntimeDirectory=thing"),
            [
                file(&format!("{root}/"), Access::Own),
                file(&format!("{root}/**"), Access::Own),
            ],
            "{preserved:?}"
        );
    }
    program.user = User::Fixed("atomos-thing".to_owned());
    assert_eq!(
        grant(&profile_of(&program), "StateDirectory=thing"),
        [
            file("/var/lib/thing/", Access::Own),
            file("/var/lib/thing/**", Access::Own),
        ]
    );
    // An account's runtime directory is never another uid's: where it is,
    // kept or not.
    program.directories.runtime_preserved = Preserved::Restart;
    assert_eq!(
        grant(&profile_of(&program), "RuntimeDirectory=thing"),
        [
            file("/run/thing/", Access::Own),
            file("/run/thing/**", Access::Own),
        ]
    );
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn a_writable_or_readable_path_is_the_path_and_what_lies_beneath_it_said_without_its_dash() {
    let mut program = plain();
    program.writable = vec!["/efi".to_owned(), "-/var/lib/other/".to_owned()];
    program.readable = vec!["/etc/thing.conf".to_owned()];
    program.own_run = Some(vec![
        Shown {
            path: "/run/other".to_owned(),
            needed: false,
            writable: false,
        },
        Shown {
            path: "/run/questions".to_owned(),
            needed: false,
            writable: true,
        },
    ]);
    let profile = profile_of(&program);
    assert_eq!(
        grant(&profile, "ReadWritePaths="),
        [
            file("/efi", Access::Own),
            file("/efi/", Access::Own),
            file("/efi/**", Access::Own),
            file("/var/lib/other", Access::Own),
            file("/var/lib/other/", Access::Own),
            file("/var/lib/other/**", Access::Own),
        ]
    );
    assert_eq!(
        grant(&profile, "ReadOnlyPaths="),
        [
            file("/etc/thing.conf", Access::Read),
            file("/etc/thing.conf/", Access::Read),
            file("/etc/thing.conf/**", Access::Read),
        ]
    );
    assert_eq!(
        grant(&profile, "BindReadOnlyPaths (its own /run)="),
        [
            file("/run/other", Access::Read),
            file("/run/other/", Access::Read),
            file("/run/other/**", Access::Read),
        ]
    );
    // A path shown to it to write in (`BindPaths=`) is written there, as
    // systemd binds it.
    assert_eq!(
        grant(&profile, "BindPaths (its own /run)="),
        [
            file("/run/questions", Access::Own),
            file("/run/questions/", Access::Own),
            file("/run/questions/**", Access::Own),
        ]
    );
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn credentials_are_read_where_systemd_puts_them_and_what_the_manager_reads_is_not_granted() {
    let mut program = plain();
    program.credentials = vec![("key".to_owned(), "/etc/thing/key".to_owned())];
    program.working_directory = Some("/srv/thing/".to_owned());
    program.environment_file = Some("/run/thing.env".to_owned());
    let profile = profile_of(&program);
    assert_eq!(
        grant(&profile, "Its credentials"),
        [
            file("/run/credentials/thing.service/", Access::Read),
            file("/run/credentials/thing.service/*", Access::Read),
        ]
    );
    // systemd.exec(5): the manager enters the one and reads the other
    // before it executes the program, and the profile holds from the
    // exec on -- so the profile is as without them.
    let bare = ProgramManifest {
        credentials: program.credentials.clone(),
        ..plain()
    };
    assert_eq!(profile, profile_of(&bare));
    // An instance of a template names its own directory.
    let instance = ProgramManifest {
        imported_credentials: vec!["key".to_owned()],
        ..ProgramManifest::new("atomos-kea@lan", "Kea on lan")
    };
    assert_eq!(
        grant(&profile_of(&instance), "Its credentials")[0],
        file("/run/credentials/atomos-kea@lan.service/", Access::Read)
    );
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn each_capability_is_the_kernel_s_name_of_it_and_none_is_given_unless_granted() {
    let all = [
        Capability::BindPrivilegedPort,
        Capability::ManageNetwork,
        Capability::RawSocket,
        Capability::ChangeOwner,
        Capability::SwitchUser,
        Capability::SetClock,
        Capability::OverridePermissions,
        Capability::SignalOthers,
        Capability::WriteAudit,
        Capability::Administer,
        Capability::ReachHardware,
        Capability::ReadEverything,
        Capability::LoadPrograms,
        Capability::RaisePriority,
        Capability::WakeAlarm,
        Capability::LoadConfinement,
    ];
    for capability in all {
        let program = ProgramManifest {
            capabilities: vec![capability, capability],
            ..plain()
        };
        let profile = profile_of(&program);
        let given: Vec<String> = profile
            .rules()
            .filter_map(|rule| match rule {
                Rule::Capability(name) => Some(format!("CAP_{}", name.to_uppercase())),
                _ => None,
            })
            .collect();
        // capabilities(7)'s names, as the unit's bounding set says them.
        let bounding: Vec<String> = capability
            .directive()
            .split(' ')
            .map(ToOwned::to_owned)
            .collect();
        assert_eq!(given, bounding, "{capability:?}");
    }
    assert!(
        profile_of(&plain())
            .rules()
            .all(|rule| !matches!(rule, Rule::Capability(_)))
    );
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn each_family_of_the_unit_s_is_opened_with_its_protocols_types_raw_ip_only_with_its_capability() {
    let networks = |network: Network, capabilities: Vec<Capability>| {
        let program = ProgramManifest {
            network,
            capabilities,
            ..plain()
        };
        let profile = profile_of(&program);
        let because = format!(
            "RestrictAddressFamilies={}",
            program
                .walls()
                .families()
                .iter()
                .map(|family| family.word())
                .collect::<Vec<_>>()
                .join(" ")
        );
        grant(&profile, &because).to_vec()
    };
    let socket = |family, kind| Rule::Network { family, kind };
    // The local family's stream is said once, among every program's.
    let unix = [
        socket(AddressFamily::Unix, SocketType::Dgram),
        socket(AddressFamily::Unix, SocketType::Seqpacket),
    ];
    assert_eq!(
        networks(Network::Unix, vec![]),
        [unix.to_vec(), vec![Rule::Unix, Rule::Dbus]].concat()
    );
    assert_eq!(
        networks(Network::Internet, vec![]),
        [
            unix.to_vec(),
            vec![
                socket(AddressFamily::Inet, SocketType::Stream),
                socket(AddressFamily::Inet, SocketType::Dgram),
                socket(AddressFamily::Inet6, SocketType::Stream),
                socket(AddressFamily::Inet6, SocketType::Dgram),
                Rule::Unix,
                Rule::Dbus,
            ],
        ]
        .concat()
    );
    assert_eq!(
        networks(Network::Ipv4, vec![Capability::RawSocket]),
        [
            unix.to_vec(),
            vec![
                socket(AddressFamily::Inet, SocketType::Stream),
                socket(AddressFamily::Inet, SocketType::Dgram),
                socket(AddressFamily::Inet, SocketType::Raw),
                Rule::Unix,
                Rule::Dbus,
            ],
        ]
        .concat()
    );
    // The kernel's view alone: netlink, no local socket, so neither the
    // peers' nor the bus's rule.
    assert_eq!(
        networks(Network::Kernel, vec![]),
        [
            socket(AddressFamily::Netlink, SocketType::Dgram),
            socket(AddressFamily::Netlink, SocketType::Raw),
        ]
    );
    assert_eq!(networks(Network::Interfaces, vec![]), []);
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn a_program_that_tells_its_manager_it_is_ready_writes_the_notify_socket_alone() {
    for kind in [Kind::Notify, Kind::Holding, Kind::Act] {
        let program = ProgramManifest { kind, ..plain() };
        assert_eq!(
            grant(&profile_of(&program), "It tells its manager it is ready"),
            [
                file("/run/systemd/notify", Access::WriteOnly),
                Rule::Network {
                    family: AddressFamily::Unix,
                    kind: SocketType::Dgram,
                },
            ],
            "{kind:?}"
        );
    }
    // One that hands its manager what it keeps tells it so whatever its
    // kind (FileDescriptorStoreMax=, NotifyAccess=main).
    let keeping = ProgramManifest {
        kept_descriptors: NonZeroU8::new(2),
        ..plain()
    };
    assert_eq!(
        grant(&profile_of(&keeping), "It tells its manager")[0],
        file("/run/systemd/notify", Access::WriteOnly)
    );
    for kind in [Kind::Simple, Kind::Oneshot, Kind::Forking] {
        let program = ProgramManifest { kind, ..plain() };
        assert!(
            profile_of(&program).rules().all(
                |rule| !matches!(rule, Rule::File { path, .. } if path == "/run/systemd/notify")
            ),
            "{kind:?}"
        );
    }
}

/// Verifies: STD-SEC-38, M4.9, M4.60. Technique: partition over root's
/// cases. Oracle: specification (`apparmor.d(5)`: a connection to a socket
/// by its path is a write of the path; D-20261230-0038-3).
///
/// The barrier before the pools, the one case that asks systemd's measuring
/// service, may write that service's socket alone; no other case may.
#[test]
fn only_the_case_that_asks_for_a_measurement_writes_the_measuring_service_s_socket() {
    let barrier = ProgramManifest {
        user: User::Root(Root::Barrier),
        ..plain()
    };
    assert_eq!(
        grant(&profile_of(&barrier), "It asks systemd's measuring service"),
        [file(
            atomos_program_manifest::PCR_EXTENSION,
            Access::WriteOnly
        )]
    );
    for case in [
        Root::Vault,
        Root::EarlyKey,
        Root::Storage,
        Root::DeviceVault,
    ] {
        let program = ProgramManifest {
            user: User::Root(case),
            ..plain()
        };
        assert!(
            profile_of(&program).rules().all(|rule| !matches!(
                rule,
                Rule::File { path, .. } if path == atomos_program_manifest::PCR_EXTENSION
            )),
            "{case:?}"
        );
    }
}

/// Verifies: STD-SEC-38, M4.9, M4.60. Technique: partition over the walls
/// of a program's own. Oracle: specification (`apparmor.d(5)`, `AppArmor` 4:
/// `attach_disconnected.path=`; the coordinator's ruling of 2026-12-30
/// 14:55).
///
/// A program that reaches what no mount of its own namespace holds, in a
/// PID namespace or a `/run` of its own, has such names attached beneath
/// their one place and may read that place alone; a profile without the
/// rule attaches nothing; and a program in no walls of its own cannot take
/// the rule.
#[test]
fn a_name_no_mount_holds_is_attached_and_read_at_its_one_place_in_walls_of_its_own_alone() {
    let reached = Some(Disconnected::SystemdAtItsEnd);
    let barrier = ProgramManifest {
        user: User::Root(Root::Barrier),
        disconnected: reached,
        ..plain()
    };
    let profile = profile_of(&barrier);
    assert_eq!(
        grant(&profile, "systemd's program asks the kind"),
        [Rule::Disconnected]
    );
    let text = profile.text();
    assert!(
        text.contains(&format!(
            "profile \"thing\" flags=(attach_disconnected, attach_disconnected.path={DISCONNECTED}) {{\n"
        )),
        "{text}"
    );
    assert!(text.contains(&format!("\n  {DISCONNECTED} r,\n")), "{text}");
    // Without the rule: no flags, nothing read there.
    let unreached = profile_of(&ProgramManifest {
        disconnected: None,
        ..barrier
    });
    assert!(unreached.rules().all(|rule| *rule != Rule::Disconnected));
    let text = unreached.text();
    assert!(text.contains("profile \"thing\" {\n"), "{text}");
    assert!(!text.contains(DISCONNECTED), "{text}");
    // Walls of its own: a PID namespace, or a `/run`, of its own.
    for walled in [
        ProgramManifest {
            pids: Pids::Own,
            disconnected: reached,
            ..plain()
        },
        ProgramManifest {
            own_run: Some(Vec::new()),
            disconnected: reached,
            ..plain()
        },
    ] {
        assert_eq!(
            grant(&profile_of(&walled), "systemd's program asks the kind"),
            [Rule::Disconnected]
        );
    }
    // Neither: refused, naming the place.
    let unwalled = ProgramManifest {
        disconnected: reached,
        ..plain()
    };
    let refused = unwalled
        .profile(&Handed::default(), &[])
        .expect_err("refused");
    assert_eq!(refused.path, DISCONNECTED);
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn each_device_granted_is_its_nodes_by_name_by_its_number_or_by_its_class_s_paths_with_its_access()
{
    let devices = |devices: Vec<Device>| {
        let program = ProgramManifest { devices, ..plain() };
        grant(&profile_of(&program), "DeviceAllow=").to_vec()
    };
    assert_eq!(
        devices(vec![Device::Tpm, Device::Framebuffer, Device::Tpm]),
        [
            file("/dev/tpmrm0", Access::Write),
            file("/dev/fb0", Access::WriteOnly),
        ]
    );
    assert_eq!(
        devices(vec![Device::VerifiedSystem, Device::PtpClocks]),
        [
            file("/dev/ptp[0-9]*", Access::Read),
            file("/dev/dm-[0-9]*", Access::Read),
        ]
    );
    assert_eq!(
        devices(vec![Device::Disks]),
        [
            file("/dev/sd[a-z]*", Access::Write),
            file("/dev/vd[a-z]*", Access::Write),
            file("/dev/nvme[0-9]*n[0-9]*", Access::Write),
            file("/dev/mmcblk[0-9]*", Access::Write),
        ]
    );
    // A slot's link, which the profile cannot follow before the machine
    // runs: a partition of a disk the machine may start from.
    assert_eq!(
        devices(vec![Device::Slot("a")]),
        [
            file("/dev/sd[a-z]*[0-9]*", Access::Write),
            file("/dev/vd[a-z]*[0-9]*", Access::Write),
            file("/dev/nvme[0-9]*n[0-9]*p[0-9]*", Access::Write),
            file("/dev/mmcblk[0-9]*p[0-9]*", Access::Write),
        ]
    );
    assert_eq!(
        devices(vec![Device::Word(&["char-alsa rw", "/dev/ttyS1 rw"])]),
        [
            file("/dev/snd/", Access::Write),
            file("/dev/snd/*", Access::Write),
            file("/dev/ttyS1", Access::Write),
        ]
    );
    // The serial word's ports on USB, by their classes.
    assert_eq!(
        devices(vec![Device::Word(&["char-ttyUSB rw", "char-ttyACM r"])]),
        [
            file("/dev/ttyUSB[0-9]*", Access::Write),
            file("/dev/ttyACM[0-9]*", Access::Read),
        ]
    );
    // ZFS's device, and what libzfs reads of the module before its first
    // question -- its version, the features and properties it supports
    // (OpenZFS's `zfs_sysfs`) --, read alone: no parameter of it.
    let zfs = devices(vec![Device::Zfs]);
    assert_eq!(
        zfs,
        [
            file("/dev/zfs", Access::Write),
            file("/sys/module/zfs/version", Access::Read),
            file("/sys/module/zfs/features.pool/", Access::Read),
            file("/sys/module/zfs/features.pool/**", Access::Read),
            file("/sys/module/zfs/properties.dataset/", Access::Read),
            file("/sys/module/zfs/properties.dataset/**", Access::Read),
            file("/sys/module/zfs/properties.pool/", Access::Read),
            file("/sys/module/zfs/properties.pool/**", Access::Read),
            file("/sys/module/zfs/properties.vdev/", Access::Read),
            file("/sys/module/zfs/properties.vdev/**", Access::Read),
        ]
    );
    assert!(
        !zfs.iter()
            .any(|rule| matches!(rule, Rule::File { path, .. } if path.contains("parameters"))),
        "{zfs:?}"
    );
    let program = ProgramManifest {
        devices: vec![Device::Zfs],
        ..plain()
    };
    assert!(
        profile_of(&program)
            .grants
            .iter()
            .any(|grant| grant.because
                == "DeviceAllow=/dev/zfs rw, and what libzfs reads of its module"),
        "{:?}",
        profile_of(&program).grants
    );
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
///
/// Over what a unit hands its program (`systemd.service(5)`'s
/// `ExecCondition=`, `systemd.socket(5)`, `apparmor.d(5)`'s network rules).
#[test]
fn what_its_unit_hands_it_is_allowed_beside_its_manifest() {
    let handed = Handed {
        conditions: vec![vec![
            "/usr/lib/atomos/atomos-time".to_owned(),
            "--synchronised".to_owned(),
        ]],
        sockets: vec![
            (AddressFamily::Inet6, SocketType::Stream),
            (AddressFamily::Unix, SocketType::Seqpacket),
        ],
    };
    let profile = plain()
        .running(&["/usr/sbin/thingd"])
        .profile(&handed, &[])
        .expect("sayable");
    assert_eq!(
        grant(&profile, "Its program and every command"),
        [
            file("/usr/lib/atomos/atomos-time", Access::Map),
            file("/usr/sbin/thingd", Access::Map),
        ]
    );
    // Whatever its unit lets it open itself: none here.
    assert_eq!(
        grant(&profile, "The sockets its manager binds and hands it"),
        [
            Rule::Network {
                family: AddressFamily::Inet6,
                kind: SocketType::Stream,
            },
            Rule::Network {
                family: AddressFamily::Unix,
                kind: SocketType::Seqpacket,
            },
            Rule::Unix,
        ]
    );
    assert_eq!(
        grant(&profile_of(&plain()), "The sockets its manager binds"),
        &[] as &[Rule]
    );
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
///
/// Over the fields a path comes from (`apparmor.d(5)`, `path_resolution(7)`).
#[test]
fn a_path_any_field_names_that_cannot_be_said_refuses_the_service_naming_it() {
    let relative = |refused: Result<Profile, atomos_program_manifest::Unsayable>| {
        refused.expect_err("refused").path
    };
    // Its program, a command it is asked by, a directory, its credentials'
    // directory, a device's node.
    assert_eq!(
        relative(
            plain()
                .running(&["thingd"])
                .profile(&Handed::default(), &[])
        ),
        "thingd"
    );
    let asked = Handed {
        conditions: vec![vec!["check".to_owned()]],
        sockets: vec![],
    };
    assert_eq!(relative(plain().profile(&asked, &[])), "check");
    let mut stepping = plain();
    stepping.directories.state = vec!["../etc".to_owned()];
    assert_eq!(
        relative(stepping.profile(&Handed::default(), &[])),
        "/var/lib/private/../etc"
    );
    let credentials = ProgramManifest {
        imported_credentials: vec!["key".to_owned()],
        ..ProgramManifest::new("thing?", "A thing of an unsayable name")
    };
    assert_eq!(
        relative(credentials.profile(&Handed::default(), &[])),
        "/run/credentials/thing?"
    );
    let device = ProgramManifest {
        devices: vec![Device::Word(&["/dev/../mem rw"])],
        ..plain()
    };
    assert_eq!(
        relative(device.profile(&Handed::default(), &[])),
        "/dev/../mem"
    );
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn a_device_class_the_table_does_not_name_or_an_access_it_cannot_say_is_refused_naming_it() {
    for (line, why) in [
        (
            "char-input rw",
            "a class of devices the profile's table does not name",
        ),
        (
            "char-alsa rwm",
            "an access to a device other than r, w and rw",
        ),
        ("block-sd", "a device's line without its access"),
        (
            "/dev/char/29:1 w",
            "a device by a number the profile's table does not name",
        ),
        (
            "/dev/block/8:0 r",
            "a device by a number the profile's table does not name",
        ),
    ] {
        let program = ProgramManifest {
            devices: vec![Device::Word(Box::leak(Box::new([line])))],
            ..plain()
        };
        let refused = program.profile(&Handed::default(), &[]).expect_err(line);
        assert_eq!(refused.program, "thing");
        assert_eq!(refused.why, why, "{line}");
        assert!(
            refused
                .to_string()
                .starts_with("the AppArmor profile of thing cannot say")
        );
    }
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn only_a_program_its_unit_shows_others_processes_reads_them_and_is_asked_as_a_tracer() {
    // The unit's own word for it: ProtectProc= left out of its walls.
    let reads_others = |program: &ProgramManifest| {
        let traces = profile_of(program)
            .rules()
            .any(|rule| *rule == Rule::TraceRead);
        let shown = !program
            .walls()
            .lines()
            .iter()
            .any(|line| line.starts_with("ProtectProc="));
        assert_eq!(traces, shown, "{program:?}");
        traces
    };
    for case in [Root::Vault, Root::EarlyKey, Root::PasswordAgent] {
        let program = ProgramManifest {
            user: User::Root(case),
            ..plain()
        };
        assert!(reads_others(&program), "{case:?}");
        assert!(
            grant(&profile_of(&program), "Other processes under /proc")
                .contains(&file("/proc/[0-9]*/**", Access::Read))
        );
    }
    // The grant of realtime scheduling reads its callers' limits, its
    // exception lifting ProtectProc=.
    assert!(reads_others(&plain().excepted(Exception::RealtimeGrant)));
    let callers = ProgramManifest {
        user: User::Fixed("atomos-thing".to_owned()),
        pids: Pids::Callers("it reads who asks it"),
        ..plain()
    };
    assert!(reads_others(&callers));
    // The console's holder runs among the machine's processes and reads its
    // own alone; the others run in a namespace of their own.
    for user in [
        User::Root(Root::ConsoleHolder),
        User::Root(Root::Storage),
        User::Fixed("atomos-thing".to_owned()),
        User::Dynamic,
    ] {
        let program = ProgramManifest {
            user: user.clone(),
            ..plain()
        };
        assert!(!reads_others(&program), "{user:?}");
    }
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn only_a_program_that_mounts_in_its_own_namespace_may_mount_and_unmount() {
    let mounting = |beneath| ProgramManifest {
        mounting: Mounting::OwnNamespace { beneath },
        user: User::Root(Root::Storage),
        ..plain()
    };
    // Directly beneath the directory its manifest names, and nowhere else:
    // never over the libraries, never a wall of systemd's taken away.
    let profile = profile_of(&mounting("/tmp"));
    assert_eq!(
        grant(&profile, "It mounts in a mount namespace of its own"),
        [
            Rule::Mount {
                fstype: "zfs",
                at: "/tmp/*/".to_owned(),
            },
            Rule::Umount {
                at: "/tmp/*/".to_owned(),
            },
        ]
    );
    assert!(
        profile
            .text()
            .contains("  mount fstype=zfs -> /tmp/*/,\n  umount /tmp/*/,\n")
    );
    assert_eq!(
        grant(&profile_of(&mounting("/run/the checks/")), "It mounts")[0],
        Rule::Mount {
            fstype: "zfs",
            at: "\"/run/the checks/*/\"".to_owned(),
        }
    );
    assert_eq!(
        mounting("/tmp/../usr")
            .profile(&Handed::default(), &[])
            .expect_err("refused")
            .path,
        "/tmp/../usr"
    );
    assert!(
        profile_of(&plain())
            .rules()
            .all(|rule| !matches!(rule, Rule::Mount { .. } | Rule::Umount { .. }))
    );
}

/// Verifies: STD-SEC-38, M4.9, REQ-PERIPHERAL-139. Technique: partition.
/// Oracle: specification (CONTRIBUTING §15.22: what the walls lifted for
/// the mounter held, its profile holds).
/// The media service's mounter mounts for the machine each of its types on
/// a medium's directory within a person's beneath its place and nowhere
/// else, writes that place alone and a drive's two switches in sysfs, and
/// reads no other process, though its exception lifts `ProtectProc=`.
#[test]
fn the_mounter_mounts_its_types_two_levels_beneath_its_place_and_reads_no_other_process() {
    let mounter = ProgramManifest {
        mounting: Mounting::TheMachines {
            beneath: "/run/media",
            types: &["vfat", "iso9660"],
        },
        user: User::Root(Root::Mounter),
        exception: Some(Exception::MachineMounts),
        ..plain()
    };
    let profile = profile_of(&mounter);
    let mounts: Vec<Rule> = grant(&profile, "It mounts for the machine")
        .iter()
        .filter(|rule| !matches!(rule, Rule::Deny { .. }))
        .cloned()
        .collect();
    assert_eq!(
        mounts,
        [
            Rule::Mount {
                fstype: "vfat",
                at: "/run/media/*/*/".to_owned(),
            },
            Rule::Mount {
                fstype: "iso9660",
                at: "/run/media/*/*/".to_owned(),
            },
            Rule::Umount {
                at: "/run/media/*/*/".to_owned(),
            },
            file("/run/media/", Access::Write),
            file("/run/media/*/", Access::Write),
            file("/run/media/*/*/", Access::Write),
            file("/sys/devices/**/usb[0-9]*/**/delete", Access::WriteOnly),
            file("/sys/devices/**/usb[0-9]*/**/remove", Access::WriteOnly),
        ]
    );
    assert!(profile.rules().all(|rule| *rule != Rule::TraceRead));
    // No temporary file system of its own, and none of the machine's.
    assert!(profile.rules().all(|rule| !matches!(rule,
        Rule::File { path, .. } if path.starts_with("/tmp") || path.starts_with("/var/tmp"))));
    assert!(profile.rules().any(|rule| *rule
        == Rule::File {
            owner: true,
            path: "/proc/[0-9]*/**".to_owned(),
            access: Access::Read,
        }));
}

/// Whether `profile` holds what the mounter's lifted walls no longer stop
/// (the coordinator's word of 2027-01-01 on the mediamounts review's
/// decision 1 (a)): each of [`MACHINE_S_MOUNTS_DENIED`] denied, no grant
/// that writes below `/proc/sys` or sysfs but a drive's two switches, and
/// no grant at all below `/home` or `/root`. What is amiss, where it is.
fn holds_the_lifted_walls(profile: &Profile) -> Result<(), String> {
    for (path, letters) in MACHINE_S_MOUNTS_DENIED {
        let denied = Rule::Deny {
            path: (*path).to_owned(),
            letters,
        };
        if !profile.rules().any(|rule| *rule == denied) {
            return Err(format!("{path} {letters} is not denied"));
        }
    }
    let switches = [
        "/sys/devices/**/usb[0-9]*/**/delete",
        "/sys/devices/**/usb[0-9]*/**/remove",
    ];
    for rule in profile.rules() {
        let Rule::File { path, access, .. } = rule else {
            continue;
        };
        let tunable = path.starts_with("/proc/sys") || path.starts_with("/sys");
        if tunable && access.writes() && !switches.contains(&path.as_str()) {
            return Err(format!("{path} is granted {}", access.letters()));
        }
        if path.starts_with("/home") || path.starts_with("/root") {
            return Err(format!("{path} is granted {}", access.letters()));
        }
    }
    Ok(())
}

/// Verifies: STD-SEC-38, M4.9, REQ-PERIPHERAL-139. Technique: fault-injection.
/// Oracle: specification (the coordinator's word of 2027-01-01 on the
/// mediamounts review's decision 1 (a); CONTRIBUTING §15.22).
/// The mounter's profile denies, in its own words, a write to the
/// kernel's tunables and every access to the homes, which the ten walls
/// lifted for it no longer stop, and grants neither; the profile's text
/// says each denial. The breakers: the profile without its denials, and
/// with a grant that writes a tunable or reads a home, each refused.
#[test]
fn the_mounter_s_profile_denies_the_tunables_and_the_homes_its_walls_no_longer_hide() {
    let mounter = ProgramManifest {
        mounting: Mounting::TheMachines {
            beneath: "/run/media",
            types: &["vfat"],
        },
        user: User::Root(Root::Mounter),
        exception: Some(Exception::MachineMounts),
        ..plain()
    };
    let profile = profile_of(&mounter);
    assert_eq!(holds_the_lifted_walls(&profile), Ok(()));
    let text = profile.text();
    for line in [
        "  deny /proc/sys/** w,\n",
        "  deny /sys/kernel/** w,\n",
        "  deny /home/{,**} rwlkmx,\n",
        "  deny /root/{,**} rwlkmx,\n",
    ] {
        assert!(text.contains(line), "{line:?} is not said:\n{text}");
    }
    // No other program's profile denies anything: its walls hold.
    assert!(
        profile_of(&plain())
            .rules()
            .all(|rule| !matches!(rule, Rule::Deny { .. }))
    );

    let mut undenied = profile.clone();
    for grant in &mut undenied.grants {
        grant
            .rules
            .retain(|rule| !matches!(rule, Rule::Deny { .. }));
    }
    assert!(holds_the_lifted_walls(&undenied).is_err(), "no denials");
    for (path, access) in [
        ("/proc/sys/kernel/**", Access::Write),
        ("/sys/module/**", Access::WriteOnly),
        ("/home/**", Access::Read),
    ] {
        let mut granted = profile.clone();
        granted.grants.push(Grant {
            because: "A breaker's grant.".to_owned(),
            rules: vec![file(path, access)],
        });
        assert!(
            holds_the_lifted_walls(&granted).is_err(),
            "{path} {access:?} granted"
        );
    }
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn what_a_trace_recorded_is_read_executed_or_connected_to_once_each_in_order() {
    let observed = [
        Observed::Read("/etc/nsswitch.conf".to_owned()),
        Observed::Executed("/usr/sbin/zpool".to_owned()),
        Observed::Read("/etc/nsswitch.conf".to_owned()),
        Observed::Read("/usr/share/zoneinfo/Etc/UTC".to_owned()),
        Observed::Connected("/run/dbus/system_bus_socket".to_owned()),
    ];
    let profile = plain()
        .profile(&Handed::default(), &observed)
        .expect("a sayable profile");
    // A connection to a socket by its path is asked as a write of the path.
    assert_eq!(
        grant(&profile, "What its trace recorded"),
        [
            file("/etc/nsswitch.conf", Access::Read),
            file("/run/dbus/system_bus_socket", Access::WriteOnly),
            file("/usr/sbin/zpool", Access::Execute),
            file("/usr/share/zoneinfo/Etc/UTC", Access::Read),
        ]
    );
}

/// Verifies: STD-SEC-38, M4.9 (archreview-r144-9 (b)). Technique:
/// partition. Oracle: specification (apparmor.d(5), "Globbing").
///
/// A traced path's tokens for a person's user ID and a login session's ID
/// are said by their patterns, so that no profile names the person or the
/// session its trace was recorded with; the rest of the path as itself.
#[test]
fn a_traced_person_or_session_is_said_by_its_pattern_never_by_its_number() {
    let observed = [
        Observed::Read("/run/systemd/users/%U".to_owned()),
        Observed::Read(
            "/sys/fs/cgroup/user.slice/user-%U.slice/session-%L.scope/cgroup.procs".to_owned(),
        ),
    ];
    let profile = plain()
        .profile(&Handed::default(), &observed)
        .expect("a sayable profile");
    assert_eq!(
        grant(&profile, "What its trace recorded"),
        [
            file("\"/run/systemd/users/[0-9]*\"", Access::Read),
            file(
                "\"/sys/fs/cgroup/user.slice/user-[0-9]*.slice/session-*.scope/cgroup.procs\"",
                Access::Read
            ),
        ]
    );
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification
/// (apparmor.d(5), "Globbing").
///
/// A traced read of a root of the trust store is said by its directory and
/// the pattern of everything beneath it, `**`: the root a program opens is
/// the one its server's chain ends in, so that a profile that named the
/// root its trace saw would refuse every server certified by another.
#[test]
fn a_traced_root_of_the_trust_store_is_said_by_its_directory_never_by_its_file() {
    let observed = [
        Observed::Read("/usr/local/share/ca-certificates/%R".to_owned()),
        Observed::Read("/usr/share/ca-certificates/%R".to_owned()),
    ];
    let profile = plain()
        .profile(&Handed::default(), &observed)
        .expect("a sayable profile");
    assert_eq!(
        grant(&profile, "What its trace recorded"),
        [
            file("\"/usr/local/share/ca-certificates/**\"", Access::Read),
            file("\"/usr/share/ca-certificates/**\"", Access::Read),
        ]
    );
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn a_path_is_said_as_itself_quoted_and_escaped_where_apparmor_would_read_it_otherwise() {
    // apparmor.d(5), "Globbing": each character of a pattern's, and of the
    // quoting, taken as itself once escaped; a `%` is the unit builder's to
    // escape for systemd and nothing to AppArmor. That the parser makes of
    // each the path alone is its oracle's (atomos-modules,
    // tests/systemd_profiles.rs).
    for (path, said) in [
        ("/etc/thing.conf", "/etc/thing.conf"),
        ("/run/thing@lan", "/run/thing@lan"),
        ("/srv/100% sure", "\"/srv/100% sure\""),
        ("/srv/a*b", "\"/srv/a\\*b\""),
        ("/srv/{a,b}", "\"/srv/\\{a,b\\}\""),
        ("/srv/[ab]^", "\"/srv/\\[ab\\]\\^\""),
        ("/srv/it's \"q\"\\x", "\"/srv/it's \\\"q\\\"\\\\x\""),
        ("/srv/#x", "\"/srv/#x\""),
    ] {
        let program = ProgramManifest {
            readable: vec![path.to_owned()],
            ..plain()
        };
        let rules = grant(&profile_of(&program), "ReadOnlyPaths=").to_vec();
        let pattern = |suffix: &str| match said.strip_suffix('"') {
            Some(quoted) => format!("{quoted}{suffix}\""),
            None => format!("{said}{suffix}"),
        };
        assert_eq!(
            rules,
            [
                file(&pattern(""), Access::Read),
                file(&pattern("/"), Access::Read),
                file(&pattern("/**"), Access::Read),
            ],
            "{path}"
        );
    }
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn a_path_the_kernel_would_judge_otherwise_is_refused_naming_it() {
    const STEP: &str = "a step of . or .., which the path the kernel judges holds none of: the \
                        profile would name a path no access has";
    for (path, why) in [
        ("relative/path", "not an absolute path"),
        ("/srv/line\nbreak", "a control character"),
        ("/srv/../etc", STEP),
        ("/srv/..", STEP),
        ("/srv/./x", STEP),
        (
            "/srv/what?",
            "a question mark, which AppArmor 4.1's parser makes a pattern of even escaped \
             (measurement 0510)",
        ),
    ] {
        let program = ProgramManifest {
            writable: vec![path.to_owned()],
            ..plain()
        };
        let refused = program.profile(&Handed::default(), &[]).expect_err(path);
        assert_eq!((refused.path.as_str(), refused.why), (path, why));
    }
    let traced = plain().profile(&Handed::default(), &[Observed::Read("srv".to_owned())]);
    assert_eq!(traced.expect_err("relative").path, "srv");
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn a_program_s_class_is_the_browser_s_the_container_host_s_a_session_s_or_a_system_service_s() {
    assert_eq!(plain().class(), Class::System);
    assert_eq!(
        plain().excepted(Exception::PacketFilter).class(),
        Class::System
    );
    assert_eq!(plain().excepted(Exception::Browser).class(), Class::App);
    assert_eq!(
        plain().excepted(Exception::ContainerHost).class(),
        Class::ContainerHost
    );
    let session = Session {
        pam: "thing".to_owned(),
        console: 2,
        screen: Screen::NodesFromLogind,
    };
    for program in [
        ProgramManifest {
            session: Some(session),
            ..plain()
        },
        ProgramManifest {
            person_bus: Some(PersonBus {
                uid: 1000,
                at: "/run/thing/bus".to_owned(),
            }),
            ..plain()
        },
        ProgramManifest {
            slice: Slice::Account(1000),
            ..plain()
        },
        ProgramManifest {
            slice: Slice::Session(1000),
            ..plain()
        },
        ProgramManifest {
            persons_own: Some(PersonsOwn {
                uid: 1000,
                home: "/home/someone".to_owned(),
                places: &[],
                runtime: false,
            }),
            ..plain()
        },
        // The login stack's holder of a session's console.
        ProgramManifest {
            user: User::Root(Root::ConsoleHolder),
            ..plain()
        },
        ProgramManifest {
            console: Some(2),
            ..plain()
        },
    ] {
        assert_eq!(program.class(), Class::Session, "{program:?}");
    }
    // What loads a system service's profile, whose policy no profile of its
    // own can precede.
    assert_eq!(
        ProgramManifest {
            user: User::Root(Root::Policy),
            ..plain()
        }
        .class(),
        Class::PolicyLoader
    );
}

/// Verifies: STD-SEC-38, STD-SEC-77, M4.9. Technique: partition over the
/// enforcement and the class. Oracle: specification (decision 0323 as
/// amended 2026-12-29: attached by `AppArmorProfile=` without `-`).
///
/// A system service whose profile is enforced is enforced -- loaded by the
/// profiles' one loader -- and names its profile in its unit without `-`;
/// one whose profile is laid alone, and a program of any other class
/// whatever its enforcement says, neither.
#[test]
fn an_enforced_system_service_names_its_profile_and_no_other_program_does() {
    let enforced = ProgramManifest {
        apparmor: Enforcement::Enforced,
        ..ProgramManifest::new("atomos-thing", "A thing")
    };
    assert!(enforced.enforced());
    let lines = enforced.walls().reach();
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.starts_with("AppArmorProfile="))
            .collect::<Vec<_>>(),
        ["AppArmorProfile=atomos-thing"]
    );
    for program in [
        ProgramManifest {
            apparmor: Enforcement::Laid,
            ..enforced.clone()
        },
        ProgramManifest {
            slice: Slice::Account(1000),
            ..enforced.clone()
        },
        ProgramManifest {
            user: User::Root(Root::Policy),
            ..enforced.clone()
        },
        enforced.clone().excepted(Exception::Browser),
    ] {
        assert!(!program.enforced(), "{program:?}");
        assert!(
            !program
                .walls()
                .lines()
                .iter()
                .any(|line| line.starts_with("AppArmorProfile")),
            "{program:?}"
        );
    }
    assert_eq!(ProgramManifest::new("x", "y").apparmor, Enforcement::Laid);
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn each_access_s_letters_say_what_it_lets_the_program_do() {
    for (access, letters, writes, executes) in [
        (Access::Read, "r", false, false),
        (Access::Map, "mr", false, false),
        (Access::Write, "rw", true, false),
        (Access::Own, "rwkl", true, false),
        (Access::WriteOnly, "w", true, false),
        (Access::Execute, "mrix", false, true),
    ] {
        assert_eq!(access.letters(), letters);
        assert_eq!(access.writes(), letters.contains('w'));
        assert_eq!(access.writes(), writes);
        assert_eq!(access.executes(), letters.contains('x'));
        assert_eq!(access.executes(), executes);
    }
}

/// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
#[test]
fn every_family_s_word_is_the_kernel_s_name_and_its_types_are_its_protocols() {
    // address_families(7) and apparmor.d(5): the family's name without
    // `AF_`, lower case, and the types its sockets are made with.
    for (family, word) in [
        (AddressFamily::Unix, "unix"),
        (AddressFamily::Inet, "inet"),
        (AddressFamily::Inet6, "inet6"),
        (AddressFamily::Netlink, "netlink"),
        (AddressFamily::Packet, "packet"),
        (AddressFamily::Pppox, "pppox"),
        (AddressFamily::Bluetooth, "bluetooth"),
        (AddressFamily::Alg, "alg"),
    ] {
        let profile = Profile {
            name: "thing".to_owned(),
            grants: vec![Grant {
                because: "a family".to_owned(),
                rules: vec![Rule::Network {
                    family,
                    kind: SocketType::Stream,
                }],
            }],
        };
        assert!(
            profile
                .text()
                .contains(&format!("\n  network {word} stream,\n")),
            "{family:?}"
        );
    }
    let types = |family| SocketType::of(family, false);
    assert_eq!(
        types(AddressFamily::Unix),
        [SocketType::Stream, SocketType::Dgram, SocketType::Seqpacket]
    );
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        assert_eq!(types(family), [SocketType::Stream, SocketType::Dgram]);
        assert_eq!(
            SocketType::of(family, true),
            [SocketType::Stream, SocketType::Dgram, SocketType::Raw]
        );
    }
    for family in [AddressFamily::Netlink, AddressFamily::Packet] {
        assert_eq!(types(family), [SocketType::Dgram, SocketType::Raw]);
        assert_eq!(SocketType::of(family, true), types(family));
    }
    assert_eq!(types(AddressFamily::Pppox), [SocketType::Stream]);
    assert_eq!(types(AddressFamily::Alg), [SocketType::Seqpacket]);
    assert_eq!(
        types(AddressFamily::Bluetooth),
        [
            SocketType::Stream,
            SocketType::Dgram,
            SocketType::Seqpacket,
            SocketType::Raw
        ]
    );
    let words: Vec<&str> = [
        SocketType::Stream,
        SocketType::Dgram,
        SocketType::Seqpacket,
        SocketType::Raw,
    ]
    .map(SocketType::word)
    .to_vec();
    assert_eq!(words, ["stream", "dgram", "seqpacket", "raw"]);
}

/// Verifies: M4.9. Technique: example. Oracle: specification
/// (`apparmor_parser(8)`, `apparmor(7)`).
///
/// The parser's path is its name in Debian's `/usr/sbin`, and each file of
/// the kernel's policy lies in the policy's directory: one fact each, which
/// the loader's unit, the build's refusals, the claims and their breakers
/// and the test daemon read.
#[test]
fn the_parser_and_the_kernel_s_policy_are_each_said_once() {
    use std::path::Path;

    use atomos_program_manifest::facts;
    assert_eq!(
        Path::new(facts::PARSER)
            .file_name()
            .and_then(std::ffi::OsStr::to_str),
        Some(facts::PARSER_NAME)
    );
    assert_eq!(facts::PARSER, "/usr/sbin/apparmor_parser");
    assert_eq!(facts::POLICY, "/sys/kernel/security/apparmor");
    for (file, name) in [
        (facts::POLICY_PROFILES, "profiles"),
        (facts::POLICY_REMOVE, ".remove"),
    ] {
        assert_eq!(Path::new(file).parent(), Some(Path::new(facts::POLICY)));
        assert_eq!(
            Path::new(file)
                .file_name()
                .and_then(std::ffi::OsStr::to_str),
            Some(name)
        );
    }
}
