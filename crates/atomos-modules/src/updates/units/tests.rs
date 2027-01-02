// SPDX-License-Identifier: Apache-2.0

//! The units of `atomos-update` as the step that writes them leaves them
//! (decisions 0067, 0078, 0094, 0097, 0098, 0099), read back as systemd
//! reads a unit: each command line unquoted by systemd.service(5)'s rules
//! for command lines, each list by systemd.unit(5)'s, the confinement held
//! to the baseline of CONTRIBUTING section 12. The oracles that hand the
//! units to `systemd-analyze verify` are ignored here and run by the
//! mechanism stage.

#![cfg(test)]

use std::collections::BTreeMap;

use atomos_config::schema::Config;
use atomos_config::schema::update::{
    ADMISSION, BRAKE_CLOCK, BRAKE_KEEP, BRAKE_KEEP_TIMER, CHECK_FAILED, ETCD_CREDENTIALS, FALLBACK,
    FALLBACK_TIMER, FLOOR, HARDWARE, LAY, ON_TRIAL, ON_TRIAL_NAMED, PROGRAM, Published, RAISE,
    REBOOT, RECEIVER, REJOIN, RENEWAL, REPORT_SOCKET, REPORTER, RESCUED_ON_TRIAL, RESTARTER,
    SLOT_RULES, SLOTS, TRIAL_REASON, TRIAL_RESTART, push_socket, receiver_socket, writer,
};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Legacy as _, Module as _};
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modulekit::sandbox::Refusing;
use atomos_modulekit::sources::Sources;
use atomos_modulekit::written::Written;

use crate::systemd::{BOOT_CHECK, DIRECTORY};
use crate::updates::units;
use crate::updates::{PUSHED, Updates, units_step};

/// The baseline of CONTRIBUTING section 12, line by line, as every unit of
/// atomos's carries it.
const BASELINE: &[&str] = &[
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "ProtectHome=yes",
    "PrivateTmp=disconnected",
    "TemporaryFileSystem=/dev/shm:mode=1777,noexec",
    "ProtectProc=invisible",
    "ProcSubset=pid",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectKernelLogs=yes",
    "ProtectControlGroups=yes",
    "ProtectClock=yes",
    "ProtectHostname=yes",
    "RestrictSUIDSGID=yes",
    "RemoveIPC=yes",
    "RestrictRealtime=yes",
    "RestrictNamespaces=yes",
    "LockPersonality=yes",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@system-service memfd_secret",
    "SystemCallErrorNumber=EPERM",
    "MemoryDenyWriteExecute=yes",
    "SystemCallFilter=~shmat shmget",
    "NoExecPaths=/ /dev /tmp /var/tmp",
    "ExecPaths=/usr",
    "UMask=0077",
    "DevicePolicy=closed",
];

/// `config` made a machine of a project that admits an administrator
/// (decision 0098), on a network the project runs -- its own, which it
/// provides -- its vault opened at boot and so giving the receiver its key,
/// and versions pushed to it from that network where `reachable`; taken by
/// stick alone, `updates.reachable_from: []`, where not.
fn pushed_to(config: &mut Config, reachable: bool) {
    let provider = atomos_config::recommended::assembled(
        atomos_config::project::FILE,
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: \
         10\nname: office\nmachines:\n  - name: gw\n    instances: one\n",
        &[(
            "gw",
            "gw.atomos.yaml",
            "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
        )],
    )
    .expect("it assembles")
    .remove(0);
    config.networks = provider.networks;
    config.published = Some(Published {
        project: "office".to_owned(),
        at: atomos_config::error::Location { line: 1, column: 1 },
        administrators: Vec::new(),
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
    });
    let written = atomos_config::project::image(
        "gw.atomos.yaml",
        "vault:\n  unlock: passphrase\nupdates: { reachable_from: [lan] }\n",
    )
    .expect("it reads");
    config.vault = written.vault;
    config.updates = written.updates;
    if !reachable {
        let defined = config.name.defined;
        config.updates = Some(atomos_yaml::Spanned::new(
            atomos_config::schema::update::Updates {
                reachable_from: atomos_yaml::Spanned::new(Vec::new(), defined),
            },
            defined,
        ));
    }
}

/// The machine `gw`, signed for: a virtual machine -- whose hypervisor's
/// clock may set its clock, so that its units wait for the clock as long
/// as they may ([`atomos_config::schema::time::settable`]) -- where `settable`,
/// one whose one network is its own where not; pushed to where `pushed`.
fn machine(settable: bool, pushed: bool) -> Config {
    let source = if settable { "target: vm\n" } else { "" };
    let mut config =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", source).expect("it reads");
    pushed_to(&mut config, pushed);
    assert_eq!(atomos_config::schema::time::settable(&config), settable);
    assert_eq!(config.receives_pushes(), pushed);
    config
}

/// What the step that writes the updater's units leaves for the machine
/// [`machine`] says, run as a build runs a step.
fn written(settable: bool, pushed: bool) -> Rootfs {
    written_of(&machine(settable, pushed))
}

/// [`machine`] pushed to, its clock settable, made a server of the
/// site's cluster `berlin`.
fn clustered() -> Config {
    let mut config = machine(true, true);
    config.cluster = Some(atomos_config::project::Cluster {
        name: "berlin".to_owned(),
        network: "lan".to_owned(),
        network_at: None,
        members_at: None,
        founded: false,
        founded_at: None,
        members: Vec::new(),
        address: "192.168.10.2".to_owned(),
        entered: atomos_config::error::Location { line: 1, column: 1 },
        objects: String::new(),
        secrets: Vec::new(),
        generations: atomos_config::workload::projection::Generations::new(),
    });
    config
}

/// What the step that writes the updater's units leaves for `config`.
fn written_of(config: &Config) -> Rootfs {
    let step = units_step(config, config.published.as_ref().expect("signed for"));
    // The interfaces the receiver listens on, carried by the step's
    // input to its run, where versions are pushed.
    assert_eq!(
        step.inputs.get(PUSHED).map(String::as_str),
        Some(if config.receives_pushes() {
            "pushed on lan"
        } else {
            "taken"
        }),
        "{:?}",
        step.inputs
    );
    let mut image = Rootfs::new();
    let (sources, written) = (Sources::new("."), Written::default());
    Updates
        .run(
            &step,
            &mut Build {
                image: &mut image,
                sources: &sources,
                sandbox: &Refusing,
                written: &written,
            },
        )
        .expect("written");
    image
}

/// The file at `path` in `rootfs`, as text.
fn text(rootfs: &Rootfs, path: &str) -> String {
    String::from_utf8(
        rootfs
            .read(path)
            .unwrap_or_else(|| panic!("{path} is written"))
            .to_vec(),
    )
    .expect("text")
}

/// The unit `name` in the units' directory, as text.
fn unit(rootfs: &Rootfs, name: &str) -> String {
    text(rootfs, &format!("{DIRECTORY}/{name}"))
}

/// What is at `path`, unresolved.
fn link(rootfs: &Rootfs, path: &str) -> Option<Content> {
    rootfs
        .entries()
        .get(&path[1..])
        .map(|entry| entry.content.clone())
}

/// A link beside `file`, as `systemctl enable` makes one.
fn beside(file: &str) -> Content {
    Content::Symlink(format!("../{file}"))
}

/// Whether `text` has `line`, whole.
fn has(text: &str, line: &str) -> bool {
    text.lines().any(|written| written == line)
}

/// The units a list `directive` of `text` names, over all its lines:
/// systemd.unit(5) adds each line's to the ones before.
fn listed(text: &str, directive: &str) -> Vec<String> {
    let key = format!("{directive}=");
    text.lines()
        .filter_map(|line| line.strip_prefix(key.as_str()))
        .flat_map(str::split_whitespace)
        .map(str::to_owned)
        .collect()
}

/// The values of `directive` in `text`, a line each.
fn values<'a>(text: &'a str, directive: &str) -> Vec<&'a str> {
    let key = format!("{directive}=");
    text.lines()
        .filter_map(|line| line.strip_prefix(key.as_str()))
        .collect()
}

/// The command lines of `directive` in `text`, each its prefixes and the
/// words the program receives, as systemd.service(5) reads them.
fn commands(text: &str, directive: &str) -> Vec<(String, Vec<String>)> {
    atomos_testkit::command_line::unit_commands(text, directive)
        .unwrap_or_else(|why| panic!("{why}"))
}

/// The words of a command, owned.
fn words(argv: &[&str]) -> Vec<String> {
    argv.iter().map(|word| (*word).to_owned()).collect()
}

/// A command run as the unit is, inside its confinement.
fn inside(argv: Vec<String>) -> (String, Vec<String>) {
    (String::new(), argv)
}

/// The units that read whether the kernel says the clock is set, inside
/// their sandboxes (decision 0207, `ClockAccess::Read`): the minimum's
/// read and raise, which wait for it, and what runs `atomos-update` with
/// the clocks read -- each push's writer, the velocity brake's clock and
/// its keeper.
fn reads_the_clock(name: &str) -> bool {
    [FLOOR, RAISE, BRAKE_CLOCK, BRAKE_KEEP].contains(&name)
        || SLOTS.iter().any(|slot| name == writer(slot))
}

/// That the unit `name`, `text`, is written by atomos and carries the
/// whole baseline, with no capability -- but `ProtectClock=`, which
/// refuses even reading the clock's discipline, in the place of the
/// calls that read it where the unit reads it ([`reads_the_clock`]).
fn assert_confined(name: &str, text: &str) {
    assert!(text.starts_with("# Written by atomos: "), "{name}:\n{text}");
    let reads = reads_the_clock(name);
    for line in BASELINE.iter().chain(&["CapabilityBoundingSet="]) {
        if reads && *line == "ProtectClock=yes" {
            assert!(!has(text, line), "{name}:\n{text}");
            assert!(has(text, "SystemCallFilter=@clock"), "{name}:\n{text}");
        } else {
            assert!(has(text, line), "{name} lacks {line}:\n{text}");
        }
    }
    assert!(!text.contains("AmbientCapabilities"), "{name}:\n{text}");
}

/// Requirement: §12b -- a process of root's that reaches systemd's
/// private socket or D-Bus is taken for an administrator, so a unit of
/// root's may open a socket only where it answers or asks over one, or
/// says its act done over the manager's notify socket (roadmap M24.107);
/// none of the updater's answers or asks over one inside its sandbox
/// (systemd starts the machine again as one succeeds, the boot loader's
/// variables are read inside, and the connections are handed in), and the
/// minimum's check alone says its act done. Technique: exhaustive over
/// every service the updates module writes, on each kind of machine (the
/// clock settable or not, pushed to or not). Oracle: §12b's rule -- every
/// unit of root's opens no socket of any family
/// (`RestrictAddressFamilies=none`) but the minimum's check, which opens a
/// local one alone behind a `/run` of its own that shows the notify
/// socket (decision 0327); and every one but the hardware's, which lists
/// the machine's interfaces, runs in a network namespace of its own.
#[test]
fn a_unit_of_root_s_the_updater_writes_opens_a_socket_only_to_say_its_act_done() {
    for (settable, pushed) in [(true, true), (true, false), (false, true), (false, false)] {
        let rootfs = written(settable, pushed);
        let mut of_root = 0;
        for (path, entry) in rootfs.entries() {
            let Content::File(bytes) = &entry.content else {
                continue;
            };
            let text = String::from_utf8_lossy(bytes);
            if !path.ends_with(".service") || !has(&text, "User=root") {
                continue;
            }
            of_root += 1;
            assert_eq!(
                has(&text, "PrivateNetwork=yes"),
                !path.ends_with(HARDWARE),
                "/{path}:\n{text}"
            );
            let says_its_act_done = path.ends_with(&format!("/{FLOOR}"));
            assert_eq!(
                has(&text, "Type=notify"),
                says_its_act_done,
                "/{path}:\n{text}"
            );
            if says_its_act_done {
                for line in [
                    "RestrictAddressFamilies=AF_UNIX",
                    "TemporaryFileSystem=/run:noexec",
                    "BindReadOnlyPaths=/run/systemd/notify",
                    "PrivateUsers=yes",
                ] {
                    assert!(has(&text, line), "{line}: /{path}:\n{text}");
                }
                continue;
            }
            assert!(
                has(&text, "RestrictAddressFamilies=none"),
                "/{path}:\n{text}"
            );
        }
        // The writers of the two slots, the reboot, the report, the
        // brake's clock, the fallback, the minimum's read and raise,
        // and the hardware's, where the machine is pushed to.
        assert!(
            of_root >= if pushed { 9 } else { 1 },
            "{of_root} units of root's, settable {settable}, pushed {pushed}"
        );
    }
}

/// Requirement: M9.63 and D-20261229-2152-4 -- the restart reads
/// `session` where the machine has a desktop, whose person in front of it
/// decides, and `unattended` where it has none, where versions are pushed;
/// where none are, nothing -- and no window, nor a zone, as no machine
/// restarts in maintenance windows. Technique: equivalence partitioning
/// over what says when. Oracle: the settings file's lines, written by the
/// updater's own writer and read back by its reader.
#[test]
fn the_settings_say_how_the_machine_restarts() {
    let mut config = machine(true, true);
    let published = config.published.clone().expect("signed for");
    let said = |config: &Config| {
        let written = crate::updates::settings(config, &published)
            .written()
            .expect("written");
        assert_eq!(
            atomos_update::settings::read(written.as_bytes()).expect("read"),
            crate::updates::settings(config, &published)
        );
        written
    };
    assert_eq!(
        said(&config),
        "project office\nmachine gw\nrestart unattended\n"
    );
    config.desktop = atomos_config::project::image(
        "gw.atomos.yaml",
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
             users: [ada]\n",
    )
    .expect("it reads")
    .desktop;
    assert_eq!(
        said(&config),
        "project office\nmachine gw\nrestart session\n"
    );
    let unpushed = machine(true, false);
    assert_eq!(said(&unpushed), "project office\nmachine gw\n");
}

/// Each slot's writer of a push, against the other's.
///
/// Requirement: decision 0098 -- a push into a slot is written by a writer
/// of that slot's own, started for a connection its socket accepts, the
/// receiver's account's alone and one at a time; it reads the push and
/// answers over it, reaches its own slot's two partitions and nothing else,
/// runs nothing outside its sandbox, leaves its reason to start the
/// machine again in a directory of its own, and starts the restart's
/// wait as it succeeds. Technique: equivalence partitioning over the two slots, each
/// held to the other's absence. Oracle: decision 0098, systemd.socket(5)
/// (`Accept=yes`, the socket's owner and mode), systemd.exec(5) (the
/// streams of a socket's instance, `RuntimeDirectory=`) and
/// systemd.unit(5) (`OnSuccess=`).
#[test]
fn each_slot_s_writer_is_started_for_a_connection_on_a_socket_of_its_own() {
    let rootfs = written(true, true);
    for (slot, other) in [("a", "b"), ("b", "a")] {
        let name = writer(slot);
        let text = unit(&rootfs, &name);
        assert_confined(&name, &text);
        for line in [
            "PrivateNetwork=yes",
            "IPAddressDeny=any",
            "RestrictAddressFamilies=none",
        ] {
            assert!(has(&text, line), "{line}:\n{text}");
        }
        let streams: Vec<&str> = text
            .lines()
            .filter(|line| line.starts_with("Standard"))
            .collect();
        assert_eq!(
            streams,
            [
                "StandardInput=socket",
                "StandardOutput=socket",
                "StandardError=journal"
            ],
            "{text}"
        );
        assert_eq!(
            commands(&text, "ExecStart"),
            [inside(words(&[PROGRAM, "take", slot]))]
        );
        assert!(commands(&text, "ExecCondition").is_empty(), "{text}");
        // A refusal a success, as the program ends it.
        assert!(has(&text, "SuccessExitStatus=3"), "{text}");
        // Nothing of the writer's runs outside its sandbox: its /run is
        // empty for every command of it (stage 3 at 0ee0371e).
        assert!(has(&text, "TemporaryFileSystem=/run:noexec"), "{text}");
        assert!(!text.contains("=+") && !text.contains("=-+"), "{text}");
        assert!(!text.contains("# Outside the sandbox"), "{text}");
        assert_eq!(
            values(&text, "DeviceAllow"),
            [
                format!("/dev/disk/atomos/{slot} rw"),
                format!("/dev/disk/atomos/{slot}-verity rw"),
            ],
            "{text}"
        );
        assert!(
            !text.contains(&format!("/dev/disk/atomos/{other}")),
            "{text}"
        );
        assert_eq!(listed(&text, "OnSuccess"), [RESTARTER]);
        for line in [
            "RuntimeDirectory=atomos-update-restart",
            "RuntimeDirectoryPreserve=yes",
        ] {
            assert!(has(&text, line), "{line}:\n{text}");
        }
        let socket = unit(&rootfs, &push_socket(slot));
        let listens = format!("ListenStream=/run/atomos-update/push-{slot}");
        for line in [
            listens.as_str(),
            "Accept=yes",
            "SocketUser=atomos-receive",
            "SocketGroup=atomos-receive",
            "SocketMode=0600",
            "DirectoryMode=0755",
            "MaxConnections=1",
            "WantedBy=sockets.target",
        ] {
            assert!(has(&socket, line), "{line}:\n{socket}");
        }
        assert_eq!(
            link(
                &rootfs,
                &format!("{DIRECTORY}/sockets.target.wants/{}", push_socket(slot))
            ),
            Some(beside(&push_socket(slot)))
        );
    }
}

/// The receiver.
///
/// Requirement: decision 0098 and the review of 2026-12-16, L4 -- a
/// connection on the receiver's port starts an instance of its own, as an
/// account with no capability, in a network namespace with no interface but
/// the loopback, a PID namespace of its own, of /run its sockets alone,
/// bounded in what it takes, given the key the project made for the machine
/// by the keyring; and a machine updated by stick alone listens for none.
/// Technique: specification-based checks of each directive, and the
/// boundary of `reachable_from: []`; its socket on the interface of
/// the network `updates.reachable_from` names alone, upheld by its
/// device (roadmap M9.61). Oracle: decision 0098, with systemd.socket(5)
/// (`BindToDevice=`, `MaxConnectionsPerSource=`), systemd.unit(5)
/// (`Upholds=`) and systemd.exec(5) (`LoadCredential=`, `PrivatePIDs=`,
/// `TemporaryFileSystem=`).
#[test]
fn the_receiver_runs_as_its_own_account_with_no_capability_on_the_connection_alone() {
    let rootfs = written(true, true);
    let socket = unit(&rootfs, &receiver_socket("lan"));
    assert!(
        socket.contains(
            "\nListenStream=7443\nBindToDevice=lan\nAccept=yes\nMaxConnections=16\n\
             MaxConnectionsPerSource=4\n"
        ),
        "{socket}"
    );
    let upholds = unit(
        &rootfs,
        "sys-subsystem-net-devices-lan.device.d/10-atomos-upholds-atomos-update-receive.conf",
    );
    assert!(
        upholds.ends_with(&format!("\n[Unit]\nUpholds={}\n", receiver_socket("lan"))),
        "{upholds}"
    );
    // All its instances at once, on however many interfaces, held to
    // what sixteen may hold -- decision 0098's bound, 1 GiB and 64
    // tasks -- in a slice of their own below the agents' layer, which
    // every instance runs in.
    let together = unit(
        &rootfs,
        "base-agent-atomos\\x2dupdate\\x2dreceive.slice.d/10-atomos-together.conf",
    );
    assert!(
        together.ends_with("\n[Slice]\nMemoryMax=1024M\nTasksMax=64\n"),
        "{together}"
    );
    let receiver = unit(&rootfs, RECEIVER);
    assert!(
        receiver.contains("\nSlice=base-agent-atomos\\x2dupdate\\x2dreceive.slice\n"),
        "{receiver}"
    );
    assert_confined(RECEIVER, &receiver);
    assert_eq!(
        commands(&receiver, "ExecStart"),
        [inside(words(&[PROGRAM, "receive"]))]
    );
    for line in [
        "StandardInput=socket",
        "StandardOutput=journal",
        "User=atomos-receive",
        "Group=atomos-receive",
        // Given the vault's key: the vault opened waited for, and never
        // started without it (Q-499).
        "Requires=atomos-vault-opened.service",
        "After=atomos-vault-opened.service",
        "ConditionPathExists=/run/atomos-keyring/give",
        "LoadCredential=receiver.key:/run/atomos-keyring/give",
        "PrivateNetwork=yes",
        "IPAddressDeny=any",
        "RestrictAddressFamilies=AF_UNIX",
        "PrivatePIDs=yes",
        "TemporaryFileSystem=/run:noexec",
        "BindReadOnlyPaths=/run/atomos-update",
        // Its own directory, shared by every instance and kept past
        // each: the lock of the one publication carried at a time.
        "RuntimeDirectory=atomos-update-receiving",
        "RuntimeDirectoryPreserve=yes",
        "MemoryMax=64M",
        "TasksMax=4",
        "RuntimeMaxSec=1d",
        "Restart=no",
    ] {
        assert!(has(&receiver, line), "{line}:\n{receiver}");
    }
    assert!(!receiver.contains("User=root"), "{receiver}");
    let alone = written(true, false);
    for gone in [RECEIVER.to_owned(), receiver_socket("lan")] {
        assert!(
            alone.read(&format!("{DIRECTORY}/{gone}")).is_none(),
            "{gone}"
        );
    }
}

/// The restart's wait, the reboot and the reporter.
///
/// Requirement: decisions 0067 and 0098, M9.63 -- the machine is started
/// again after a write, or a fallback, alone: by a unit that runs
/// nothing and is started on the reason the unit that decided left,
/// which a writer that refused and a version not on trial leave none
/// of, once the restart's wait -- started on the same reason -- found
/// its moment and succeeded; the wait reads logind as an account of its
/// own, never root, and is started again after every failure; the
/// reporter reads, as root, writes nothing and reaches no device, on a
/// socket of the receiving account's, a few connections at a time, the
/// reasons a writer left among what it reads. Technique:
/// specification-based checks. Oracle:
/// systemd.unit(5) (`SuccessAction=`, `ConditionDirectoryNotEmpty=`), the
/// measurement of 2026-12-23 on systemd 257 (a unit skipped by its
/// `ExecCondition=` triggers its `OnSuccess=`, one skipped by a
/// condition of systemd's does not), and decision 0098.
#[test]
fn the_reboot_follows_a_write_alone_and_the_reporter_reads_alone() {
    let rootfs = written(true, true);
    let reboot = unit(&rootfs, REBOOT);
    assert_confined(REBOOT, &reboot);
    for line in [
        "Type=oneshot",
        "SuccessAction=reboot",
        "ConditionDirectoryNotEmpty=/run/atomos-update-restart",
    ] {
        assert!(has(&reboot, line), "{line}:\n{reboot}");
    }
    assert_eq!(
        reboot
            .lines()
            .filter(|line| line.starts_with("Exec") && !line.starts_with("ExecPaths="))
            .collect::<Vec<_>>(),
        Vec::<&str>::new(),
        "{reboot}"
    );
    let restarter = unit(&rootfs, RESTARTER);
    assert_confined(RESTARTER, &restarter);
    assert_eq!(
        commands(&restarter, "ExecStart"),
        [inside(words(&[PROGRAM, "restart"]))]
    );
    assert_eq!(listed(&restarter, "OnSuccess"), [REBOOT]);
    for line in [
        "Type=oneshot",
        "ConditionDirectoryNotEmpty=/run/atomos-update-restart",
        "User=atomos-restart",
        "Restart=on-failure",
        "RestartSec=1min",
        "RestartSteps=4",
        "RestartMaxDelaySec=16min",
        "StartLimitIntervalSec=0",
        "PrivatePIDs=yes",
        "KillSignal=SIGKILL",
        "RestrictAddressFamilies=AF_UNIX",
        "PrivateNetwork=yes",
    ] {
        assert!(has(&restarter, line), "{line}:\n{restarter}");
    }
    // It decides when, never whether: it starts the machine again by no
    // action of its own, and nothing but its one command runs.
    for absent in ["SuccessAction", "User=root", "ExecCondition", "=+"] {
        assert!(!restarter.contains(absent), "{absent}:\n{restarter}");
    }
    let reporter = unit(&rootfs, REPORTER);
    assert_confined(REPORTER, &reporter);
    assert!(
        has(&reporter, "BindReadOnlyPaths=-/run/atomos-update-restart"),
        "{reporter}"
    );
    assert_eq!(
        commands(&reporter, "ExecStart"),
        [inside(words(&[PROGRAM, "report"]))]
    );
    for line in [
        "StandardInput=socket",
        "StandardOutput=socket",
        "StandardError=journal",
        "TemporaryFileSystem=/run:noexec",
        "User=root",
        "PrivatePIDs=yes",
        "TimeoutStartSec=1min",
    ] {
        assert!(has(&reporter, line), "{line}:\n{reporter}");
    }
    for absent in [
        "ReadWritePaths",
        "DeviceAllow",
        "BindReadOnlyPaths=/dev\n",
        "=+",
    ] {
        assert!(!reporter.contains(absent), "{absent}:\n{reporter}");
    }
    let socket = unit(&rootfs, REPORT_SOCKET);
    for line in [
        "ListenStream=/run/atomos-update/report",
        "Accept=yes",
        "SocketUser=atomos-receive",
        "MaxConnections=4",
    ] {
        assert!(has(&socket, line), "{line}:\n{socket}");
    }
    assert_eq!(
        link(
            &rootfs,
            &format!("{DIRECTORY}/sockets.target.wants/{REPORT_SOCKET}")
        ),
        Some(beside(REPORT_SOCKET))
    );
}

/// The restart's wait under its own profile, enforced.
///
/// Verifies: STD-SEC-38, STD-SEC-77, M4.9, M9.63 (the coordinator's ruling
/// of 2027-01-01). Requirement: the restart's wait runs under its own
/// `AppArmor` profile, enforced -- attached without `-`, the one loader of
/// the machine's enforced profiles wanted and ordered before it -- which
/// grants what it reads beside the bus, each said in its manifest (decision
/// 0411): the reasons, the update's settings and the peak of its own
/// memory; the system bus's messages and local sockets; no capability,
/// and nothing written but its own temporary files and the runtime
/// directory it marks that it waits in, which systemd removes at each of
/// its ends (the coordinator's choice A of 2027-01-01). Technique:
/// specification-based checks. Oracle: the unit builder's rules for an
/// enforced manifest and `apparmor.d(5)`.
#[test]
fn the_restart_s_wait_runs_under_its_own_profile_enforced() {
    let rootfs = written(true, true);
    let restarter = unit(&rootfs, RESTARTER);
    let peak = format!("/sys/fs/cgroup/base.slice/base-agent.slice/{RESTARTER}/memory.peak");
    for line in [
        "AppArmorProfile=atomos-update-restart".to_owned(),
        "RuntimeDirectory=atomos-update-waiting".to_owned(),
        "Wants=atomos-apparmor-profiles.service".to_owned(),
        "After=atomos-apparmor-profiles.service".to_owned(),
        format!("ReadOnlyPaths=/run/atomos-update-restart /etc/atomos/update -{peak}"),
    ] {
        assert!(has(&restarter, &line), "{line}:\n{restarter}");
    }
    let profile = text(&rootfs, "/etc/apparmor.d/atomos-update-restart");
    for rule in [
        "profile \"atomos-update-restart\" {".to_owned(),
        "  /run/atomos-update-restart/** r,".to_owned(),
        "  /etc/atomos/update r,".to_owned(),
        format!("  {peak} r,"),
        "  dbus,".to_owned(),
        "  network unix dgram,".to_owned(),
    ] {
        assert!(has(&profile, &rule), "{rule}:\n{profile}");
    }
    // No capability, and nothing of the machine's written: its own
    // temporary files and the mark's directory alone.
    assert!(!profile.contains("capability"), "{profile}");
    let mark = [
        "  /run/atomos-update-waiting/ rwkl,",
        "  /run/atomos-update-waiting/** rwkl,",
    ];
    for line in profile.lines().filter(|line| line.ends_with(" rwkl,")) {
        assert!(
            line.starts_with("  owner ") || mark.contains(&line),
            "{line}:\n{profile}"
        );
    }
    for line in mark {
        assert!(has(&profile, line), "{line}:\n{profile}");
    }
    assert!(atomos_config::expectations::is_enforced(RESTARTER));
}

/// A server of a site's cluster's restart into a version written.
///
/// Requirement: roadmap M5.244 -- a member restarts into a new version
/// only while the other voters keep the quorum without it, decided on
/// the machine; a start gives the cluster's turn back; no new privilege
/// but k3s's client of etcd, which systemd reads. Technique:
/// equivalence partitioning, a server of a cluster against a machine of
/// none. Oracle: systemd.unit(5) (`OnSuccess=`, `Condition...=`),
/// systemd.exec(5) (`User=`, `LoadCredential=`/`SetCredential=`,
/// `RuntimeDirectoryPreserve=`) and systemd.resource-control(5)
/// (`IPAddressAllow=`/`IPAddressDeny=`).
#[test]
fn a_server_of_a_cluster_restarts_once_its_admission_succeeds_and_gives_the_turn_back() {
    let config = clustered();
    // The program told the cluster, which it asks the administrator's
    // word on the quorum for, read by its own reader.
    let published = config.published.as_ref().expect("signed for");
    let lines = crate::updates::settings(&config, published)
        .written()
        .expect("written");
    let told = atomos_update::settings::read(lines.as_bytes()).expect("read");
    assert_eq!(told.cluster.as_deref(), Some("berlin"));
    let rootfs = written_of(&config);
    // The moment is waited for before the cluster's turn is taken, whose
    // lease a wait for a person or an inhibitor would outlast (M9.63):
    // each writer starts the wait, and the wait the admission.
    for slot in SLOTS {
        assert_eq!(
            listed(&unit(&rootfs, &writer(slot)), "OnSuccess"),
            [RESTARTER]
        );
    }
    assert_eq!(listed(&unit(&rootfs, RESTARTER), "OnSuccess"), [ADMISSION]);
    let admission = unit(&rootfs, ADMISSION);
    assert_eq!(listed(&admission, "OnSuccess"), [REBOOT]);
    assert_eq!(
        commands(&admission, "ExecStart"),
        [inside(words(&[PROGRAM, "admission"]))]
    );
    let rejoin = unit(&rootfs, REJOIN);
    assert_eq!(
        commands(&rejoin, "ExecStart"),
        [inside(words(&[PROGRAM, "rejoin"]))]
    );
    assert!(
        has(
            &admission,
            "ConditionDirectoryNotEmpty=/run/atomos-update-restart"
        ),
        "{admission}"
    );
    for (text, directory) in [
        (&admission, "atomos-update-admission"),
        (&rejoin, "atomos-update-rejoin"),
    ] {
        for line in [
            "User=atomos-quorum".to_owned(),
            "IPAddressDeny=any".to_owned(),
            "IPAddressAllow=127.0.0.0/8".to_owned(),
            "RuntimeDirectoryPreserve=yes".to_owned(),
            format!("RuntimeDirectory={directory}"),
            "TimeoutStartSec=6min".to_owned(),
            "TemporaryFileSystem=/run:noexec".to_owned(),
        ]
        .into_iter()
        .chain(ETCD_CREDENTIALS.iter().flat_map(|(name, file)| {
            [
                format!("LoadCredential={name}:{file}"),
                format!(
                    "SetCredential={name}:{}",
                    atomos_secret::credential::NOT_GIVEN
                ),
            ]
        })) {
            assert!(has(text, &line), "{line}:\n{text}");
        }
        assert!(!has(text, "User=root"), "{text}");
    }
    // The report reads how each stands, and the reasons a writer left.
    let reporter = unit(&rootfs, REPORTER);
    for directory in [
        "/run/atomos-update-admission",
        "/run/atomos-update-rejoin",
        "/run/atomos-update-restart",
    ] {
        assert!(reporter.contains(directory), "{directory}:\n{reporter}");
    }
    // A machine of no cluster restarts once its wait succeeds, after its
    // writer's success, and has none of the units.
    let alone = written(true, true);
    for slot in SLOTS {
        assert_eq!(
            listed(&unit(&alone, &writer(slot)), "OnSuccess"),
            [RESTARTER]
        );
        assert!(!listed(&unit(&alone, &writer(slot)), "After").contains(&REJOIN.to_owned()));
    }
    // The trial's start again started by its reason alone (roadmap
    // M9.103): the reboot wanted by the target the reason reaches.
    assert_eq!(
        listed(&unit(&alone, FALLBACK), "OnSuccess"),
        Vec::<String>::new()
    );
    assert_eq!(listed(&unit(&alone, REBOOT), "WantedBy"), [TRIAL_RESTART]);
    // The restart's wait starts the reboot once its moment came (M9.63).
    assert_eq!(listed(&unit(&alone, RESTARTER), "OnSuccess"), [REBOOT]);
    for name in [ADMISSION, RENEWAL, REJOIN] {
        assert!(alone.read(&format!("{DIRECTORY}/{name}")).is_none());
    }
    assert!(!unit(&alone, REPORTER).contains("/run/atomos-update-admission"));
}

/// A server of a site's cluster back from its restart.
///
/// Requirement: roadmap M5.244 -- the turn renewed once k3s started,
/// so that it does not lapse while the version is on trial; given back
/// once the boot is marked good, never while a push's admission runs;
/// the trial's start again admitted as a writer's restart is; no
/// ordering cycle with the boot's own check. Technique:
/// specification-based, the units a server of a cluster starts at its
/// start read against the order systemd gives them. Oracle:
/// systemd.unit(5) (`DefaultDependencies=`,
/// `Requires=`, `After=`, `OnSuccess=`), systemd.special(7)
/// (`boot-complete.target`) and systemd-boot-check-no-failures.service(8).
#[test]
fn a_server_back_renews_the_turn_and_gives_it_back_once_its_start_is_marked_good() {
    let rootfs = written_of(&clustered());
    let admission = unit(&rootfs, ADMISSION);
    let rejoin = unit(&rootfs, REJOIN);
    // The turn given back once k3s started, the turn renewed and the
    // boot is marked good -- a boot that does not complete gives none
    // back -- and never while a push's admission runs: each writer
    // waits for the rejoin. No default dependencies, which would order
    // multi-user.target after it and so after boot-complete.target: a
    // cycle with systemd-boot-check-no-failures, after multi-user.target
    // and before boot-complete.target, on every counted start.
    assert!(has(&rejoin, "DefaultDependencies=no"), "{rejoin}");
    assert_eq!(
        listed(&rejoin, "Requires"),
        ["basic.target", "boot-complete.target"]
    );
    assert_eq!(
        listed(&rejoin, "After"),
        [
            "basic.target",
            atomos_config::project::K3S_UNIT,
            RENEWAL,
            "boot-complete.target",
            "systemd-bless-boot.service"
        ]
    );
    assert_eq!(listed(&rejoin, "Conflicts"), ["shutdown.target"]);
    assert_eq!(listed(&rejoin, "Before"), ["shutdown.target"]);
    for slot in SLOTS {
        assert!(
            listed(&unit(&rootfs, &writer(slot)), "After").contains(&REJOIN.to_owned()),
            "{slot}"
        );
    }
    // The admission waits for nothing of the cluster's: the fallback of a
    // boot that hangs starts it too, and a rejoin waits for that boot.
    assert!(listed(&admission, "After").is_empty(), "{admission}");
    // The trial's start again admitted as a writer's is, started by the
    // trial's reason alone (roadmap M9.103): the admission wanted by the
    // target the reason reaches, never the reboot itself.
    assert_eq!(
        listed(&unit(&rootfs, FALLBACK), "OnSuccess"),
        Vec::<String>::new()
    );
    assert_eq!(listed(&admission, "WantedBy"), [TRIAL_RESTART]);
    assert_eq!(
        listed(&unit(&rootfs, REBOOT), "WantedBy"),
        Vec::<String>::new()
    );
    // Asked again at every reload while its reason stands, bounded in
    // rate: five starts within one start of k3s, and at the limit
    // nothing given up -- no action, the next start after it asks again
    // (decision 0148, the coordinator's ruling of 2026-12-29).
    assert_eq!(listed(&admission, "StartLimitBurst"), ["5"]);
    assert_eq!(listed(&admission, "StartLimitIntervalSec"), ["240"]);
    assert!(!admission.contains("StartLimitAction"), "{admission}");
    // The restart's wait starts the admission once its moment came, never
    // the reboot itself (M9.63).
    assert_eq!(listed(&unit(&rootfs, RESTARTER), "OnSuccess"), [ADMISSION]);
    // The turn renewed once k3s started, at every start, as the same
    // account and with the same credentials, keeping nothing past its
    // run -- and waited for by nothing (decision 0148, amended
    // 2026-12-27, Q-623): with the default dependencies,
    // multi-user.target, and the boot's mark of good after it, would
    // wait through it for k3s's readiness, that is for the cluster's
    // quorum.
    let renewal = unit(&rootfs, RENEWAL);
    assert_eq!(
        commands(&renewal, "ExecStart"),
        [inside(words(&[PROGRAM, "renew"]))]
    );
    assert_eq!(
        listed(&renewal, "After"),
        ["basic.target", atomos_config::project::K3S_UNIT]
    );
    assert!(has(&renewal, "DefaultDependencies=no"), "{renewal}");
    assert_eq!(listed(&renewal, "Conflicts"), ["shutdown.target"]);
    assert_eq!(listed(&renewal, "Before"), ["shutdown.target"]);
    assert!(!renewal.contains("RuntimeDirectory"), "{renewal}");
    for name in [RENEWAL, REJOIN] {
        assert_eq!(
            link(
                &rootfs,
                &format!("{DIRECTORY}/multi-user.target.wants/{name}")
            ),
            Some(beside(name))
        );
    }
    for line in [
        "User=atomos-quorum",
        "IPAddressDeny=any",
        "IPAddressAllow=127.0.0.0/8",
        "TimeoutStartSec=6min",
        "TemporaryFileSystem=/run:noexec",
    ] {
        assert!(has(&renewal, line), "{line}:\n{renewal}");
    }
    for (name, file) in ETCD_CREDENTIALS {
        assert!(
            has(&renewal, &format!("LoadCredential={name}:{file}")),
            "{renewal}"
        );
    }
}

/// k3s's client of etcd, handed to the units that ask the cluster's
/// quorum from k3s's files, and a default in place of each where k3s has
/// not made it.
///
/// Requirement: roadmap M5.244 -- the admission, the renewal and the
/// rejoin start on a server whose k3s has not made its client of etcd,
/// and their program says which file; where k3s has made it, they are
/// handed it, and a credential of the same name the machine was handed
/// at its start stands in for none (decision 0337); and the three are
/// written from one declaration, which `updates:quorum_uncredentialed`
/// reads a copy of the renewal of. Technique: specification-based, each
/// credential line of the three units read against systemd's rules for
/// a source that does not read, the files against those k3s keeps, the
/// image's credential stores holding nothing of them, and the three
/// units' user and walls against one another.
/// Oracle: systemd.exec(5) -- `LoadCredential=` by an absolute path reads
/// that file and no store, and one that does not read fails the unit
/// unless a `SetCredential=` of its name stands beside it, which "will
/// act as default"; `config_parse_set_credential` of systemd 257
/// (`src/core/load-fragment.c`) refuses an empty one in a unit file.
#[test]
fn the_units_that_ask_etcd_load_k3s_s_files_by_path_with_a_default_beside_each() {
    let rootfs = written_of(&clustered());
    let sentence = atomos_secret::credential::NOT_GIVEN;
    for name in [ADMISSION, RENEWAL, REJOIN] {
        let text = unit(&rootfs, name);
        let loaded: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("Credential"))
            .collect();
        assert_eq!(
            loaded,
            ETCD_CREDENTIALS
                .iter()
                .map(|(credential, file)| format!("LoadCredential={credential}:{file}"))
                .chain(
                    ETCD_CREDENTIALS
                        .iter()
                        .map(|(credential, _)| format!("SetCredential={credential}:{sentence}"))
                )
                .collect::<Vec<_>>(),
            "{name}"
        );
    }
    // The files k3s keeps its client of etcd in, as the k3s module
    // names its directory; and nothing of them in a credential store,
    // which a credential loaded by its name would be looked up in.
    for (name, file) in ETCD_CREDENTIALS {
        assert!(
            file.starts_with(&format!("{}/etcd/", atomos_config::project::K3S_TLS)),
            "{file}"
        );
        for store in ["/etc/credstore", "/run/credstore", "/usr/lib/credstore"] {
            assert!(!rootfs.exists(&format!("{store}/{name}")), "{store}/{name}");
        }
    }
    // The three of one declaration: the same user and the same walls,
    // so that what `updates:quorum_uncredentialed` reads in a copy of
    // the renewal is what each is handed and how each is confined -- but
    // where what each writes is unexecutable: its own runtime directory,
    // which the admission has and the renewal not (`WRITE_XOR_EXECUTE`).
    let declared = |name: &str| {
        let text = unit(&rootfs, name);
        let walls = text.split_once("# Decided by atomos").map(|(_, walls)| {
            walls
                .split("\n[Install]")
                .next()
                .unwrap_or(walls)
                .lines()
                .filter(|line| !line.starts_with("NoExecPaths=%t/"))
                .collect::<Vec<_>>()
                .join("\n")
        });
        let who: Vec<String> = text
            .lines()
            .filter(|line| line.starts_with("User=") || line.starts_with("Group="))
            .map(str::to_owned)
            .collect();
        (who, walls)
    };
    let renewal = declared(RENEWAL);
    assert!(renewal.1.is_some(), "{}", unit(&rootfs, RENEWAL));
    for name in [ADMISSION, REJOIN] {
        assert_eq!(declared(name), renewal, "{name}");
    }
    let admission = unit(&rootfs, ADMISSION);
    assert!(
        admission.contains("\nNoExecPaths=%t/atomos-update-admission\n"),
        "{admission}"
    );
    // And the renewal, which that claim copies, starts nothing as its
    // run ends, whatever it ends with: a copy of it started by hand
    // takes no step of the updater's.
    let text = unit(&rootfs, RENEWAL);
    for starts in [
        "OnSuccess=",
        "OnFailure=",
        "SuccessAction=",
        "FailureAction=",
    ] {
        assert!(
            !text.lines().any(|line| line.starts_with(starts)),
            "{starts}:\n{text}"
        );
    }
}

/// The slots' udev rules.
///
/// Requirement: decision 0067 -- the slots' partitions are linked by where
/// they lie, udev asking the program of the partitions of a root's and a
/// root verity's type alone, under the names the writer is allowed by.
/// Technique: specification-based check of the two rules that decide.
/// Oracle: the Discoverable Partitions Specification's type GUIDs for an
/// x86-64 root and its verity, and udev(7) (`IMPORT{program}`, `$env{}`).
#[test]
fn the_slots_are_linked_by_rules_that_ask_the_program() {
    let rules = text(&written(true, true), SLOT_RULES);
    assert!(
        rules.contains(
            "ENV{DEVTYPE}==\"partition\", ENV{ID_PART_ENTRY_TYPE}==\"\
                 4f68bce3-e8cd-4db1-96e7-fbcaf984b709|2c7357ed-ebd2-46d9-aec1-23d437ec2bf5\", \
                 IMPORT{program}=\"/usr/lib/atomos/atomos-update slot-of %k\"\n"
        ),
        "{rules}"
    );
    assert!(
        rules.contains("ENV{ATOMOS_SLOT}==\"?*\", SYMLINK+=\"disk/atomos/$env{ATOMOS_SLOT}\"\n"),
        "{rules}"
    );
    assert!(rules.starts_with("# Written by atomos: updates"), "{rules}");
}

/// Every wait for the clock.
///
/// Requirement: decisions 0078, 0098 and 0207, and the finding of
/// 2026-12-23 (`ingress:privilege_unheld`: the raise's wait held every
/// capability, run with `+`) -- whether the clock is set is asked by
/// the time service's own wait, inside the sandbox of the unit that
/// waits: the raise's typed, `atomos-time wait`, no shell around it, no
/// `+`; the minimum's check's in its own program, `floor check`, told
/// whether anything can set the clock, as the configuration has it, so
/// that it waits where its verdict needs the clock alone (decision 0078,
/// as amended 2026-12-26); no mark left for another unit to read, and no
/// unit of its own; the units that read the clock are granted the
/// reading of its discipline and nothing to change it. Technique:
/// exhaustive over every unit the updates module writes, on each kind of
/// machine (the clock settable or not, pushed to or not). Oracle: the
/// decisions, and systemd.exec(5) (`+` lifts the bounding set;
/// `ProtectClock=` refuses `@clock`).
#[test]
fn every_wait_for_the_clock_is_typed_and_inside_its_unit_s_sandbox() {
    for (settable, pushed) in [(true, true), (true, false), (false, true), (false, false)] {
        let rootfs = written(settable, pushed);
        let mut waits = 0;
        for (path, entry) in rootfs.entries() {
            let Content::File(bytes) = &entry.content else {
                continue;
            };
            let text = String::from_utf8_lossy(bytes);
            assert!(!path.contains("atomos-update-clock"), "/{path}");
            assert!(!text.contains("atomos-update-clock"), "/{path}:\n{text}");
            if !path.ends_with(".service") {
                continue;
            }
            for directive in ["ExecCondition", "ExecStartPre", "ExecStart"] {
                for (prefix, argv) in commands(&text, directive) {
                    let asks = argv.iter().any(|word| word.contains("atomos-time"));
                    if !asks {
                        continue;
                    }
                    waits += 1;
                    assert!(!prefix.contains('+'), "/{path}: {prefix}{argv:?}");
                    assert_eq!(
                        argv[..2],
                        ["/usr/lib/atomos/atomos-time", "wait"],
                        "/{path}"
                    );
                    assert!(
                        has(&text, "SystemCallFilter=@clock") && !has(&text, "ProtectClock=yes"),
                        "/{path}:\n{text}"
                    );
                }
            }
        }
        // The raise's, on every machine.
        assert_eq!(waits, 1, "settable {settable}, pushed {pushed}");
        // The minimum's check, which waits in its own program where its
        // verdict needs the clock, told whether anything can set it.
        let floor = unit(&rootfs, FLOOR);
        let said = if settable { "settable" } else { "unsettable" };
        assert_eq!(
            commands(&floor, "ExecStart").last(),
            Some(&inside(words(&[PROGRAM, "floor", "check", said]))),
            "{floor}"
        );
        assert!(
            has(&floor, "SystemCallFilter=@clock") && !has(&floor, "ProtectClock=yes"),
            "{floor}"
        );
    }
    let rootfs = written(true, true);
    let pushed = unit(&rootfs, &writer("a"));
    assert!(
        !pushed.contains("time-sync") && !pushed.contains("time-wait"),
        "{pushed}"
    );
}

/// What the writer waits for, and how it is held.
///
/// Requirement: decisions 0078 and 0098 -- the writer starts after the
/// minimum is read and raised, whose units wait for the clock at a boot,
/// wanting the hardware without requiring it, never held back by a unit
/// failed since the version was marked good; requiring the velocity
/// brake's clock, whose failure -- the ledger's anchor not kept, the
/// cause said -- refuses the pass (decision 0097 as amended
/// 2026-12-26); alone in a PID namespace, `/dev` read-only by a bind of its own,
/// stopped at once, a day at most, `/efi` the one path it writes, the
/// clock's discipline its to read, as it asks the kernel itself, and its
/// reads and writes counted so that it says what it held as it stops
/// (measurement 0240).
/// Technique: specification-based checks of the lists and directives.
/// Oracle: decisions 0078 and 0098, systemd.resource-control(5)
/// (`IOAccounting=`), systemd.unit(5) (`Wants=` against
/// `Requires=`), and stage 3 at 0ee0371e (a PID namespace mounts `/dev`
/// writable over `ReadOnlyPaths=/dev`).
#[test]
fn the_writer_waits_for_the_minimum_and_stops_at_once() {
    let rootfs = written(true, true);
    let pushed = unit(&rootfs, &writer("a"));
    assert_eq!(listed(&pushed, "Requires"), [BRAKE_CLOCK], "{pushed}");
    assert_eq!(listed(&pushed, "Wants"), [HARDWARE]);
    assert_eq!(
        listed(&pushed, "After"),
        [
            "boot-complete.target",
            "systemd-bless-boot.service",
            FLOOR,
            RAISE,
            HARDWARE,
            BRAKE_CLOCK
        ]
    );
    for line in [
        "User=root",
        "SystemCallFilter=@clock",
        "PrivatePIDs=yes",
        "BindReadOnlyPaths=/dev",
        "KillSignal=SIGKILL",
        "TimeoutStartSec=1d",
        "ReadWritePaths=/efi",
        "IOAccounting=yes",
    ] {
        assert!(has(&pushed, line), "{line}:\n{pushed}");
    }
    assert!(!pushed.contains("\nReadOnlyPaths=/dev"), "{pushed}");
    assert!(!has(&pushed, "ProtectClock=yes"), "{pushed}");
}

/// The trial's reason, left last, starts the reboot by itself (roadmap
/// M9.103), as `rootfs` has it written: a path unit on the reason
/// reaches a target that stays active once reached and wants the reboot
/// -- never `fallback`'s own success, which systemd 257 may count while
/// the trial runs.
fn started_by_its_reason(rootfs: &Rootfs, fallback: &str) {
    assert_eq!(
        listed(fallback, "OnSuccess"),
        Vec::<String>::new(),
        "{fallback}"
    );
    let path = text(
        rootfs,
        &format!("{DIRECTORY}/atomos-update-trial-restart.path"),
    );
    for line in [
        format!("PathExists={TRIAL_REASON}"),
        format!("Unit={TRIAL_RESTART}"),
        "WantedBy=paths.target".to_owned(),
    ] {
        assert!(has(&path, &line), "{line}:\n{path}");
    }
    let restart = text(rootfs, &format!("{DIRECTORY}/{TRIAL_RESTART}"));
    let read = atomos_unit_file::UnitFile::read(&restart).expect("a unit systemd reads");
    assert!(
        read.sections().iter().any(|section| section.name == "Unit"),
        "{restart}"
    );
    assert_eq!(
        link(
            rootfs,
            &format!("{DIRECTORY}/paths.target.wants/atomos-update-trial-restart.path")
        ),
        Some(beside("atomos-update-trial-restart.path"))
    );
    assert_eq!(
        link(
            rootfs,
            &format!("{DIRECTORY}/{TRIAL_RESTART}.wants/{REBOOT}")
        ),
        Some(beside(REBOOT))
    );
    assert_eq!(
        TRIAL_REASON,
        format!(
            "{}/{}",
            atomos_config::schema::update::RESTART,
            atomos_update::machine::Restart::Trial.file()
        )
    );
}

/// The fallback and its deadline.
///
/// Requirement: decision 0067 -- a version on trial whose boot did not
/// complete within the trial window is started again, and nothing else is;
/// the window counted from when the vault is open, the boot not held back
/// for it; what decides runs confined; a unit that would stop the machine
/// starts it again on trial, and emergency and rescue mode do too within
/// the window. Technique: specification-based checks of the fallback, the
/// timer and the two drop-ins `atomos-trial-generator` lays. Oracle:
/// decision 0067, systemd.timer(5) (`OnActiveSec=`, `Unit=`, default
/// dependencies) and systemd.unit(5) (`FailureAction=`, `SuccessAction=`,
/// `OnSuccess=`).
#[test]
fn a_version_on_trial_whose_boot_does_not_complete_falls_back_by_itself() {
    let rootfs = written(true, true);
    let fallback = unit(&rootfs, FALLBACK);
    assert_confined(FALLBACK, &fallback);
    for line in [
        "PrivateNetwork=yes",
        "RestrictAddressFamilies=none",
        "PrivatePIDs=yes",
    ] {
        assert!(has(&fallback, line), "{line}:\n{fallback}");
    }
    // It decides, confined, and leaves its reason for the restart's wait,
    // which starts the reboot at once for a trial.
    assert_eq!(
        commands(&fallback, "ExecStart"),
        [inside(words(&[PROGRAM, "trial"]))]
    );
    assert!(
        commands(&fallback, "ExecCondition").is_empty(),
        "{fallback}"
    );
    started_by_its_reason(&rootfs, &fallback);
    // Ordered as a service's default dependencies order it, and
    // requiring no target, so that starting it adds no target's wants
    // to the transaction: a check that failed before `sysinit.target`
    // is not started again by its own `OnFailure=`.
    assert!(has(&fallback, "DefaultDependencies=no"), "{fallback}");
    assert_eq!(
        listed(&fallback, "After"),
        ["sysinit.target", "basic.target"]
    );
    assert!(listed(&fallback, "Requires").is_empty(), "{fallback}");
    assert!(listed(&fallback, "Wants").is_empty(), "{fallback}");
    assert_eq!(listed(&fallback, "Conflicts"), ["shutdown.target"]);
    assert_eq!(listed(&fallback, "Before"), ["shutdown.target"]);
    // Active once it ran, so that the trial runs to its end whatever
    // systemd counted of it, and a second check's failure after a run
    // that ended well finds its first verdict standing.
    for line in [
        "Type=oneshot",
        "RemainAfterExit=yes",
        "RuntimeDirectory=atomos-update-restart",
        "RuntimeDirectoryPreserve=yes",
    ] {
        assert!(has(&fallback, line), "{line}:\n{fallback}");
    }
    let timer = unit(&rootfs, FALLBACK_TIMER);
    assert!(
        timer.contains(
            "\nDefaultDependencies=no\nRequires=sysinit.target\nAfter=sysinit.target \
                 atomos-keyring.service\n"
        ),
        "{timer}"
    );
    for line in [
        "OnActiveSec=15min",
        "Unit=atomos-update-fallback.service",
        "WantedBy=multi-user.target",
    ] {
        assert!(has(&timer, line), "{line}:\n{timer}");
    }
    assert_eq!(
        link(
            &rootfs,
            &format!("{DIRECTORY}/multi-user.target.wants/{FALLBACK_TIMER}")
        ),
        Some(beside(FALLBACK_TIMER))
    );
    let on_trial = text(&rootfs, ON_TRIAL);
    assert!(
        on_trial.ends_with("\n[Unit]\nFailureAction=reboot\n"),
        "{on_trial}"
    );
    let rescued = text(&rootfs, RESCUED_ON_TRIAL);
    assert!(
        rescued.ends_with(
            "\n[Unit]\nSuccessAction=reboot\nFailureAction=reboot\n\n[Service]\n\
                 RuntimeMaxSec=15min\n"
        ),
        "{rescued}"
    );
    // And the generator that lays both, which systemd runs before it
    // loads a unit.
    assert_eq!(
        link(
            &rootfs,
            "/etc/systemd/system-generators/atomos-trial-generator"
        ),
        Some(Content::Symlink(
            atomos_config::schema::update::TRIAL_GENERATOR.to_owned()
        ))
    );
}

/// Requirement: decision 0078 -- a check of the boot's assessment that
/// fails for good starts the fallback at once; and systemd is never left to
/// weigh which of several failed checks started it (measurement 0573).
/// Technique: specification-based checks of the target, its link and the
/// check's drop-in. Oracle: systemd.unit(5) (`OnFailure=`, `WantedBy=`,
/// `.wants/`) and systemd.target(5).
#[test]
fn a_check_that_fails_reaches_the_target_that_wants_the_fallback_alone() {
    let rootfs = written(true, true);
    let fallback = unit(&rootfs, FALLBACK);
    // A check that fails reaches the target that wants the fallback, and
    // the target is the one unit that wants it: the fallback's own
    // `OnFailure=`-sources are none, so that systemd never weighs which of
    // several failed checks started it.
    let check_failed = text(&rootfs, &format!("{DIRECTORY}/{CHECK_FAILED}"));
    let directives: Vec<&str> = check_failed
        .lines()
        .filter(|line| !line.starts_with('#') && line.contains('='))
        .collect();
    assert_eq!(
        directives,
        ["Description=A check of the boot's assessment failed for good"]
    );
    assert_eq!(listed(&fallback, "WantedBy"), [CHECK_FAILED]);
    assert_eq!(
        link(
            &rootfs,
            &format!("{DIRECTORY}/{CHECK_FAILED}.wants/{FALLBACK}")
        ),
        Some(beside(FALLBACK))
    );
    let wanting: Vec<&String> = rootfs
        .entries()
        .keys()
        .filter(|path| path.contains(".wants/") && path.ends_with(&format!("/{FALLBACK}")))
        .collect();
    assert_eq!(
        wanting,
        [&format!(
            "{}/{CHECK_FAILED}.wants/{FALLBACK}",
            &DIRECTORY[1..]
        )]
    );
    let checked: Vec<&String> = rootfs
        .entries()
        .iter()
        .filter(|(_, entry)| {
            matches!(&entry.content, Content::File(bytes)
                if String::from_utf8_lossy(bytes)
                    .lines()
                    .any(|line| line == format!("OnFailure={CHECK_FAILED}")))
        })
        .map(|(path, _)| path)
        .collect();
    assert!(
        checked
            .iter()
            .any(|path| path.ends_with(&format!("{FLOOR}.d/{BOOT_CHECK}"))),
        "{checked:?}"
    );
}

/// The names `atomos-init`, `atomos-trial-generator`, the
/// configuration's claims and the units share.
///
/// Requirement: decisions 0067 and 0098 -- `atomos-trial-generator`
/// lays the drop-ins where the build carries them, over the units where
/// the build writes them; each socket starts the template the
/// configuration names beside it. Technique: equality of each name to the
/// one its reader holds. Oracle: the readers' own constants
/// (`atomos_init::slot`) and systemd.socket(5) (a socket with
/// `Accept=yes` named `<name>.socket` starts `<name>@.service`).
#[test]
fn the_names_atomos_init_and_the_configuration_read_are_the_ones_written() {
    assert_eq!(&DIRECTORY[1..], atomos_init::slot::UNITS);
    assert_eq!(&ON_TRIAL[1..], atomos_init::slot::ON_TRIAL);
    assert_eq!(ON_TRIAL_NAMED, atomos_init::slot::ON_TRIAL_NAMED);
    assert_eq!(&RESCUED_ON_TRIAL[1..], atomos_init::slot::RESCUED_ON_TRIAL);
    let accepting: Vec<(String, String)> = units::services(&["lan".to_owned()], true, true)
        .into_iter()
        .filter(|service| service.accepting.is_some())
        .map(|service| {
            let socket = if service.program.name == units::name_of(RECEIVER, "@.service") {
                format!("{}@lan.socket", service.program.name)
            } else {
                format!("{}.socket", service.program.name)
            };
            (format!("{}@.service", service.program.name), socket)
        })
        .collect();
    let mut named = vec![(RECEIVER.to_owned(), receiver_socket("lan"))];
    named.extend(SLOTS.map(|slot| (writer(slot), push_socket(slot))));
    named.push((REPORTER.to_owned(), REPORT_SOCKET.to_owned()));
    assert_eq!(accepting, named);
    let deadline = units::fallback_deadline();
    assert_eq!(format!("{}.timer", deadline.service), FALLBACK_TIMER);
    assert_eq!(format!("{}.service", deadline.service), FALLBACK);
}

/// What `systemd-analyze verify` says of `units`, each written by its
/// name into a directory of the test's own -- the lines that say a setting
/// it could not read, or a unit it would not start for one.
fn unread_settings(units: &[(String, String)]) -> Vec<String> {
    let temporary = tempfile::tempdir().expect("a directory");
    let paths: Vec<std::path::PathBuf> = units
        .iter()
        .map(|(name, text)| {
            let path = temporary.path().join(name);
            std::fs::write(&path, text).expect("written");
            path
        })
        .collect();
    let argv = atomos_testkit::systemd::verify(&paths);
    let out = atomos_testkit::run::command(&argv[0])
        .args(&argv[1..])
        .output()
        .expect("systemd-analyze runs");
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .lines()
    .filter(|line| {
        ["ignoring", "bad unit file setting", "fatal error"]
            .iter()
            .any(|said| line.contains(said))
    })
    .map(str::to_owned)
    .collect()
}

/// The units that ask the clock, read by systemd.
///
/// Requirement: decisions 0078 and 0098 -- the minimum's read, its raise,
/// the velocity brake's clock and its keeper are loaded whole, whether
/// something can set the clock or not: a line systemd cannot read once
/// left the raise a unit it would not load, and so no raise at all. Technique: equivalence
/// partitioning over the clock settable and not, and a mutant -- a
/// misspelled directive -- that proves the check reads. Oracle:
/// `systemd-analyze verify`, systemd's own reader.
#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_every_line_of_the_units_that_ask_the_clock() {
    for settable in [true, false] {
        let rootfs = written(settable, true);
        let units: Vec<(String, String)> = [FLOOR, RAISE, BRAKE_CLOCK, BRAKE_KEEP]
            .into_iter()
            .map(|name| (name.to_owned(), unit(&rootfs, name)))
            .collect();
        assert_eq!(unread_settings(&units), Vec::<String>::new(), "{settable}");
    }
    let rootfs = written(true, true);
    let broken = [
        (FLOOR.to_owned(), unit(&rootfs, FLOOR)),
        (
            RAISE.to_owned(),
            unit(&rootfs, RAISE).replace("ExecCondition=", "ExecConditon="),
        ),
    ];
    let said = unread_settings(&broken);
    assert!(
        said.iter()
            .any(|line| line.contains(RAISE) && line.contains("ExecConditon")),
        "{said:?}"
    );
}

/// The units that decide whether the machine starts again, and the one
/// that does, read by systemd.
///
/// Requirement: decisions 0067 and 0098, M9.63 -- the reboot, which runs
/// no command, the restart's wait, which runs the updater's restart as
/// an account of its own, the fallback and a writer, which leave its
/// reason, are loaded whole: a oneshot with no command but
/// `SuccessAction=` is one systemd takes. Technique: every unit of the restart, and a mutant -- a
/// misspelled condition -- that proves the check reads. Oracle:
/// `systemd-analyze verify`, systemd's own reader.
#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_every_line_of_the_units_that_start_the_machine_again() {
    let rootfs = written(true, true);
    let units: Vec<(String, String)> = [REBOOT, RESTARTER, FALLBACK]
        .into_iter()
        .map(str::to_owned)
        .chain([writer("a")])
        .map(|name| {
            let text = unit(&rootfs, &name);
            (name, text)
        })
        .collect();
    assert_eq!(unread_settings(&units), Vec::<String>::new());
    let broken = [(
        REBOOT.to_owned(),
        unit(&rootfs, REBOOT).replace("ConditionDirectoryNotEmpty=", "ConditionDirectoryEmty="),
    )];
    let said = unread_settings(&broken);
    assert!(
        said.iter()
            .any(|line| line.contains(REBOOT) && line.contains("ConditionDirectoryEmty")),
        "{said:?}"
    );
}

/// The units that ask the cluster's etcd, read by systemd.
///
/// Requirement: roadmap M5.244 -- the admission, the renewal and the
/// rejoin start on a server whose k3s has not made its client of etcd:
/// every credential line of theirs is one systemd reads from a unit
/// file, the default beside each among them. Technique: the three units
/// of a server of a cluster, and a mutant -- each default empty, the
/// form the units had before, which started only a transient unit
/// (measurement 0114, run 8, amended 2026-12-27) -- that systemd reads
/// past. Oracle: `systemd-analyze verify`, systemd's own reader, whose
/// `SetCredential=` refuses a value that is empty.
#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_every_line_of_the_units_that_ask_etcd() {
    let rootfs = written_of(&clustered());
    let read = |name: &str| (name.to_owned(), unit(&rootfs, name));
    let asking = [ADMISSION, RENEWAL, REJOIN];
    // The reboot beside them, which the admission starts on its success.
    let units: Vec<(String, String)> = asking.into_iter().chain([REBOOT]).map(read).collect();
    assert_eq!(unread_settings(&units), Vec::<String>::new());
    let sentence = atomos_secret::credential::NOT_GIVEN;
    let emptied: Vec<(String, String)> = units
        .into_iter()
        .map(|(name, text)| {
            let text = ETCD_CREDENTIALS.iter().fold(text, |text, (credential, _)| {
                text.replace(
                    &format!("SetCredential={credential}:{sentence}\n"),
                    &format!("SetCredential={credential}:\n"),
                )
            });
            (name, text)
        })
        .collect();
    let said = unread_settings(&emptied);
    for name in asking {
        for (credential, _) in ETCD_CREDENTIALS {
            assert!(
                said.iter().any(|line| line.contains(name)
                    && line.contains("Invalid syntax")
                    && line.contains(&format!("{credential}:"))),
                "{name} {credential}: {said:?}"
            );
        }
    }
}

/// The drop-in laid over emergency and rescue mode, read by systemd.
///
/// Requirement: decision 0067 -- a version on trial in emergency or rescue
/// mode starts the machine again within the trial window; laid as
/// `atomos-trial-generator` lays it over the units Debian's systemd
/// ships, every word of it read. Technique: the drop-in laid over both units, and a mutant
/// that proves the drop-in is read. Oracle: `systemd-analyze verify` over
/// Debian's own `emergency.service` and `rescue.service`.
#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_verifies_what_is_laid_over_emergency_and_rescue_mode() {
    let rescued = text(&written(true, true), RESCUED_ON_TRIAL);
    let temporary = tempfile::tempdir().expect("a directory");
    let directory = temporary.path();
    let units: Vec<std::path::PathBuf> = atomos_init::slot::RESCUE_UNITS
        .iter()
        .map(|name| {
            let unit = directory.join(name);
            std::fs::copy(
                std::path::Path::new(atomos_testkit::systemd::VENDOR_UNITS).join(name),
                &unit,
            )
            .expect("Debian's unit");
            let drop_ins = directory.join(format!("{name}.d"));
            std::fs::create_dir_all(&drop_ins).expect("made");
            std::fs::write(drop_ins.join(ON_TRIAL_NAMED), &rescued).expect("written");
            unit
        })
        .collect();
    let verified = |units: &[std::path::PathBuf]| {
        let argv = atomos_testkit::systemd::verify(units);
        let out = atomos_testkit::run::command(&argv[0])
            .args(&argv[1..])
            .output()
            .expect("systemd-analyze runs");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };
    let said = verified(&units);
    assert!(said.trim().is_empty(), "systemd-analyze verify:\n{said}");
    std::fs::write(
        directory
            .join(format!("{}.d", atomos_init::slot::RESCUE_UNITS[0]))
            .join(ON_TRIAL_NAMED),
        rescued.replace("SuccessAction", "SuccesAction"),
    )
    .expect("written");
    assert!(verified(&units).contains("SuccesAction"));
}

/// The minimum's read, a check of the boot's assessment.
///
/// Requirement: decision 0078 -- the read of the minimum is a check
/// `boot-complete.target` requires and is ordered after, whose failure for
/// good starts the fallback at once; the raise, after the target, is none;
/// and a machine nobody signs versions for has no units of the updater's,
/// and so no fallback to start. Technique: specification-based check of the
/// drop-in's `[Unit]` and the link, and the boundary of a machine nobody
/// signs for. Oracle: decision 0078 and systemd.unit(5) (`OnFailure=`,
/// `.requires/`).
#[test]
fn the_minimum_s_read_is_a_check_whose_failure_starts_the_fallback() {
    let rootfs = written(true, true);
    let drop_in = |unit: &str| {
        rootfs
            .read(&format!("{DIRECTORY}/{unit}.d/{BOOT_CHECK}"))
            .map(|text| String::from_utf8(text.to_vec()).expect("text"))
    };
    let check = drop_in(FLOOR).expect("the minimum's read is a check");
    // Ordered before the target, falling back, and after the TPM it
    // reads: its target and the resource manager's device.
    let ordered: Vec<&str> = check.lines().skip_while(|line| *line != "[Unit]").collect();
    assert_eq!(
        ordered,
        [
            "[Unit]",
            "Before=boot-complete.target",
            "OnFailure=atomos-update-check-failed.target",
            "Wants=tpm2.target dev-tpmrm0.device",
            "After=tpm2.target dev-tpmrm0.device",
        ],
        "{check}"
    );
    assert_eq!(
        rootfs
            .entries()
            .get(&format!("{}/{FLOOR}.d/{BOOT_CHECK}", &DIRECTORY[1..]))
            .map(|entry| entry.mode),
        Some(0o644)
    );
    // The target reached on the check's own pass, never on its unit's
    // state alone (roadmap M9.101): the file the check leaves on a
    // passing verdict, asserted by PID 1 as it starts the target.
    let asserted = text(
        &rootfs,
        &format!("{DIRECTORY}/boot-complete.target.d/{FLOOR}.conf"),
    );
    let asserted: Vec<&str> = asserted
        .lines()
        .skip_while(|line| *line != "[Unit]")
        .collect();
    assert_eq!(
        asserted,
        ["[Unit]", "AssertPathExists=/run/atomos-update-floor/held"]
    );
    let required = link(
        &rootfs,
        &format!("{DIRECTORY}/boot-complete.target.requires/{FLOOR}"),
    );
    let unit_file = format!("/{FLOOR}");
    assert!(
        matches!(&required, Some(Content::Symlink(target)) if target.ends_with(&unit_file)),
        "{required:?}"
    );
    assert_eq!(drop_in(RAISE), None, "after the target, no check of it");
    let unsigned = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let steps = Updates
        .steps(&unsigned, &Generated::default())
        .expect("planned");
    assert!(
        steps.iter().all(|step| !step.inputs.contains_key(PUSHED)),
        "{steps:?}"
    );
}

/// Verifies: REQ-UPDATE-103. Technique: specification-based checks of
/// the unit and its timer, on each kind of machine. Oracle: the
/// program's own mode (`atomos-update brake keep <days>`) and
/// systemd.timer(5) (`OnCalendar=hourly`, `Unit=`; no `Persistent=`, an
/// hour missed coming back within the hour of the start).
///
/// Where versions are pushed, the velocity brake's ledger is kept every
/// hour for the project's `retention.security_evidence` (decision 0160)
/// by `atomos-update brake keep`, after the brake's clock unit read the
/// clocks, writing the ESP alone and reading what the clock unit left,
/// confined as every unit of the updater's; nowhere else.
#[test]
fn the_velocity_brake_s_ledger_is_kept_every_hour_for_the_security_evidence_s_period() {
    let rootfs = written(true, true);
    let keep = unit(&rootfs, BRAKE_KEEP);
    assert_confined(BRAKE_KEEP, &keep);
    assert_eq!(
        commands(&keep, "ExecStart"),
        [inside(
            [PROGRAM, "brake", "keep", "90"].map(str::to_owned).to_vec()
        )]
    );
    assert_eq!(listed(&keep, "Wants"), [BRAKE_CLOCK]);
    assert!(
        listed(&keep, "After")
            .iter()
            .any(|unit| unit == BRAKE_CLOCK),
        "{keep}"
    );
    assert!(has(&keep, "ReadWritePaths=/efi"), "{keep}");
    assert!(
        has(
            &keep,
            &format!("BindReadOnlyPaths=-{}", atomos_brake::clock::DIRECTORY)
        ),
        "{keep}"
    );
    assert!(has(&keep, "TimeoutStartSec=10min"), "{keep}");
    // It reads no minimum: it keeps the ledger by its own clocks.
    assert!(!keep.contains(atomos_image::floor::DIRECTORY), "{keep}");
    // Where nothing can set the clock, it is told so.
    let unsettable = unit(&written(false, true), BRAKE_KEEP);
    assert_eq!(
        commands(&unsettable, "ExecStart"),
        [inside(
            [PROGRAM, "brake", "keep", "90", "unsettable"]
                .map(str::to_owned)
                .to_vec()
        )]
    );
    let timer = unit(&rootfs, BRAKE_KEEP_TIMER);
    for line in [
        "OnCalendar=hourly",
        "RandomizedDelaySec=5min",
        &format!("Unit={BRAKE_KEEP}"),
    ] {
        assert!(has(&timer, line), "{line}:\n{timer}");
    }
    // No stamp of systemd's on the pool every hour (measurement 0577).
    assert!(!timer.contains("Persistent="), "{timer}");
    assert_eq!(
        link(
            &rootfs,
            &format!("{DIRECTORY}/timers.target.wants/{BRAKE_KEEP_TIMER}")
        ),
        Some(beside(BRAKE_KEEP_TIMER))
    );
    // Where no version is pushed, the brake keeps no ledger to keep.
    let taken = written(true, false);
    for absent in [BRAKE_KEEP, BRAKE_KEEP_TIMER] {
        assert!(
            taken.read(&format!("{DIRECTORY}/{absent}")).is_none(),
            "{absent}"
        );
    }
}

/// The velocity brake's clocks.
///
/// Requirement: decision 0097 and the brief tpmnv's item 5 -- the writer
/// reaches no TPM, so the boot and the TPM's clock are read by a oneshot
/// the writer requires, started again before each pass, into a directory
/// shown the writer read-only; its second command, the program's `brake
/// anchor`, keeps the ledger's anchor through `atomos-tpm` -- no shell, no
/// `-`: a refusal fails the unit and with it the pass. Ordered after the
/// TPM's device and `tpm2.target`. Never held back by systemd's limit of
/// starts, which every writer's start would otherwise run into after five
/// in ten seconds (QA's look on train S, 2026-12-29: `start-limit-hit`,
/// the writer's dependency failed). Technique: specification-based
/// checks. Oracle: decision 0097, decision 0099 and systemd.unit(5)
/// (`StartLimitIntervalSec=0`), systemd.exec(5) (`%b`, the boot's
/// identifier) and systemd.service(5) (the `-` prefix).
#[test]
fn the_velocity_brake_s_clocks_are_read_by_a_unit_of_their_own_before_each_pass() {
    let rootfs = written(true, true);
    let (clock, pushed) = (unit(&rootfs, BRAKE_CLOCK), unit(&rootfs, &writer("a")));
    let directory = atomos_brake::clock::DIRECTORY;
    assert!(
        clock.lines().any(|line| line == "StartLimitIntervalSec=0"),
        "{clock}"
    );
    assert!(
        listed(&pushed, "Requires")
            .iter()
            .any(|unit| unit == BRAKE_CLOCK),
        "{pushed}"
    );
    assert!(
        !listed(&pushed, "Wants")
            .iter()
            .any(|unit| unit == BRAKE_CLOCK),
        "{pushed}"
    );
    assert!(
        listed(&pushed, "After")
            .iter()
            .any(|unit| unit == BRAKE_CLOCK),
        "{pushed}"
    );
    // Bound without a `-`: the unit that makes it is required.
    assert!(
        has(&pushed, &format!("BindReadOnlyPaths={directory}")),
        "{pushed}"
    );
    assert!(!pushed.contains("tpmrm0") && !pushed.contains("SupplementaryGroups"));
    let ran = commands(&clock, "ExecStart");
    assert!(has(&clock, "Environment=ATOMOS_BOOT=%b"), "{clock}");
    assert_eq!(
        ran,
        [
            inside(words(&[PROGRAM, "brake", "clock"])),
            inside(words(&[PROGRAM, "brake", "anchor"])),
        ]
    );
    assert_confined(BRAKE_CLOCK, &clock);
    assert!(!clock.contains("RemainAfterExit"), "{clock}");
    assert_eq!(
        listed(&clock, "After"),
        ["tpm2.target", "dev-tpmrm0.device"]
    );
    assert_eq!(
        listed(&clock, "Wants"),
        ["tpm2.target", "dev-tpmrm0.device"]
    );
    for line in [
        "Type=oneshot",
        "RuntimeDirectory=atomos-brake",
        "RuntimeDirectoryPreserve=yes",
        "DeviceAllow=/dev/tpmrm0 rw",
        "SupplementaryGroups=tss",
        "PrivateNetwork=yes",
        "PrivatePIDs=yes",
        "TimeoutStartSec=3min",
    ] {
        assert!(has(&clock, line), "{line}:\n{clock}");
    }
    assert!(!clock.contains("=+") && !clock.contains("=-+"), "{clock}");
}

/// The record of the last version marked good.
///
/// Requirement: decision 0094 -- written into the TPM by the program
/// before the counter is raised, and nothing kept in `/var`, which is
/// memory; five minutes each for the record, the clock and the counter.
/// Technique: the raise's commands compared, in order, with the
/// program's modes. Oracle: decision 0094.
#[test]
fn the_record_of_the_last_version_proven_is_raised_before_the_minimum() {
    let rootfs = written(true, true);
    let (floor, raise) = (unit(&rootfs, FLOOR), unit(&rootfs, RAISE));
    assert_eq!(
        commands(&raise, "ExecStart"),
        [
            inside(words(&[PROGRAM, "floor", "record"])),
            inside(words(&[PROGRAM, "floor", "raise"])),
            inside(words(&[PROGRAM, "floor", "held", "settable"])),
        ]
    );
    for text in [&floor, &raise] {
        assert!(!text.contains("StateDirectory="), "{text}");
    }
    assert!(has(&raise, "TimeoutStartSec=1200s"), "{raise}");
}

/// The raise the clock holds back: said, and done once the clock comes.
///
/// Requirement: the brief raiseunsaid -- after every pass of the raise,
/// skipped by its condition among them, what is outstanding of it is
/// judged in its sandbox (`floor outstanding`, after its steps, and
/// never failing the unit for it), and the clock synchronised later in
/// the same start starts it again: it is wanted by the time service's
/// target of the clock synchronised, beside `multi-user.target`, and
/// its condition still waits for the clock as before. Technique:
/// specification-based checks of the unit's lines. Oracle:
/// systemd.service(5) -- `ExecStopPost=` runs after a pass
/// `ExecCondition=` skipped -- and systemd.unit(5)'s `WantedBy=`, as
/// measured on systemd 257 (measurement 0415).
#[test]
fn a_raise_the_clock_held_back_is_judged_after_each_pass_and_started_as_the_clock_comes() {
    for (settable, pushed) in [(true, true), (true, false), (false, true), (false, false)] {
        let rootfs = written(settable, pushed);
        let raise = unit(&rootfs, RAISE);
        // What makes it happen, as the configuration says: the clock's
        // to raise, or a time source's it lacks (the coordinator's
        // ruling of 2026-12-26 on the review, 3 b).
        let clock = if settable {
            atomos_image::floor::SETTABLE
        } else {
            atomos_image::floor::UNSETTABLE
        };
        assert_eq!(
            commands(&raise, "ExecStopPost"),
            [inside(words(&[PROGRAM, "floor", "outstanding", clock]))],
            "{raise}"
        );
        assert!(
            has(
                &raise,
                &format!(
                    "WantedBy=multi-user.target {}",
                    atomos_config::schema::time::SYNCHRONISED_TARGET
                )
            ),
            "{raise}"
        );
        // Active once it ran, so that the target's start again as a
        // reload re-reads its path unit runs it no more (measurement
        // 0415: seven of ten reloads ran a oneshot that did not stay).
        assert!(has(&raise, "RemainAfterExit=yes"), "{raise}");
        let wanted = format!(
            "/etc/systemd/system/{}.wants/{RAISE}",
            atomos_config::schema::time::SYNCHRONISED_TARGET
        );
        assert_eq!(
            rootfs.entry(&wanted).map(|entry| entry.content.clone()),
            Some(beside(RAISE)),
            "{wanted}"
        );
    }
}

/// What stops the raise, and how.
///
/// Requirement: the brief floodkept (realuse-r11-10) -- the raise's wait
/// for the clock in its condition is stopped only by what stops the raise
/// itself: the minimum's read it needs (`Requisite=`) and the shutdown
/// (`Conflicts=`), never the clock's keeper, whose stop in
/// `updates:clock_wait_unprivileged` came just before the claim's own
/// restart of the raise; and that restart's stop is `SIGKILL`, as for
/// every first process of a PID namespace of its own that answers no
/// `SIGTERM`, so that its run fails with result `signal`. Technique:
/// specification-based checks of the unit's lines, every dependency of
/// its own that carries a stop or a restart to it read whole; the keeper's
/// side is its own module's, whose unit names none of the updater's
/// (`tests/golden/time`). Oracle: systemd.unit(5) -- `Requires=`,
/// `Requisite=`, `BindsTo=`, `PartOf=` and `StopPropagatedFrom=` carry a
/// stop or a restart of the unit they name, `StopWhenUnneeded=` stops it
/// once nothing needs it, `Conflicts=` the start of the unit it names --
/// and systemd.kill(5)'s `KillSignal=`.
#[test]
fn the_raise_is_stopped_by_the_minimum_s_read_and_the_shutdown_alone_and_at_once() {
    for settable in [true, false] {
        let raise = unit(&written(settable, true), RAISE);
        // Every directive of its own that carries a stop or a restart to
        // it, `StopWhenUnneeded=` among them, whose value would stand in
        // the list beside the units.
        let stopping: Vec<String> = [
            "Requires",
            "Requisite",
            "BindsTo",
            "PartOf",
            "StopPropagatedFrom",
            "StopWhenUnneeded",
            "Conflicts",
        ]
        .into_iter()
        .flat_map(|directive| listed(&raise, directive))
        .collect();
        assert_eq!(stopping, [FLOOR, "shutdown.target"], "{raise}");
        for line in ["PrivatePIDs=yes", "KillSignal=SIGKILL"] {
            assert!(has(&raise, line), "{line}:\n{raise}");
        }
    }
}

/// What skips the raise's pass, and what fails it.
///
/// Requirement: the review of the brief floodkept, finding 1 (the
/// coordinator's decision 1 (a)) -- the raise's condition that waits for
/// the clock skips the pass only by the answer it chooses, the clock not
/// set within its time ([`atomos_time::program::NOT_YET`]), and fails it
/// where it could not judge the clock
/// ([`atomos_time::program::UNWAITED`]), so that the layers' claims, which
/// count a pass its condition skipped as the base kept serving, never count
/// a failure so; the one other status in the skip's range, the usage's, the
/// condition's command line held here word for word never meets. Technique:
/// specification-based checks of the unit's conditions and of the wait's
/// declared statuses. Oracle: systemd.service(5) -- an `ExecCondition=`
/// that exits 1 to 254 skips the unit, 255 or a signal fails it.
#[test]
fn the_raise_s_wait_for_the_clock_skips_its_pass_by_its_answer_alone() {
    let raise = unit(&written(true, true), RAISE);
    assert_eq!(
        commands(&raise, "ExecCondition"),
        [
            inside(words(&[PROGRAM, "marked-good"])),
            inside(words(&[
                atomos_config::schema::time::PROGRAM,
                "wait",
                "300"
            ])),
        ]
    );
    let statuses: Vec<u8> = atomos_time::command_line::WAIT
        .exits
        .iter()
        .map(|exit| exit.status)
        .collect();
    let skipping: Vec<u8> = statuses
        .iter()
        .copied()
        .filter(|status| (1..=254).contains(status))
        .collect();
    assert_eq!(
        skipping,
        [
            atomos_arguments::USAGE.status,
            atomos_time::program::NOT_YET
        ]
    );
    assert!(
        statuses.contains(&atomos_time::program::UNWAITED),
        "{statuses:?}"
    );
    assert_eq!(
        atomos_config::schema::time::NOT_YET,
        atomos_time::program::NOT_YET
    );
}

/// The minimum's two units.
///
/// Requirement: decision 0078 -- the counter read through `atomos-tpm` (before
/// `boot-complete.target` and after the TPM's device by its check's
/// drop-in, which the test of the check holds), a minute of tries under
/// a deadline, then held by the program, which waits for the clock in its
/// own sandbox where its verdict needs it alone (as amended 2026-12-26:
/// no step of the unit waits for a clock a version's trial does not
/// need); raised once the version is marked good and the clock set -- five
/// minutes waited for it, inside the sandbox too -- with
/// no default dependencies -- with them `multi-user.target`, which wants
/// it, would be ordered after it, a cycle with
/// `systemd-boot-check-no-failures` on a counted start. Technique:
/// specification-based checks, the commands compared with the program's
/// modes, and no `$` unexpanded. Oracle: decision 0078 and
/// systemd.service(5) (`$` expanded in a command line, `ExecCondition=`).
#[test]
fn the_minimum_version_is_read_before_boot_complete_and_raised_once_marked_good() {
    let rootfs = written(true, true);
    let (floor, raise) = (unit(&rootfs, FLOOR), unit(&rootfs, RAISE));
    // One command, one process from the TPM's read to the verdict
    // (roadmap M9.102): no read of a command before it that systemd
    // could count as done early.
    assert_eq!(
        commands(&floor, "ExecStart"),
        [inside(words(&[PROGRAM, "floor", "check", "settable"]))]
    );
    for (name, text) in [(FLOOR, &floor), (RAISE, &raise)] {
        assert_confined(name, text);
        assert!(!text.contains("TPM2TOOLS"), "{text}");
        for line in [
            "RuntimeDirectory=atomos-update-floor",
            "RuntimeDirectoryPreserve=yes",
            "DeviceAllow=/dev/tpmrm0 rw",
            "SupplementaryGroups=tss",
            "PrivateNetwork=yes",
            "User=root",
            "PrivatePIDs=yes",
        ] {
            assert!(has(text, line), "{line}:\n{text}");
        }
        assert!(
            listed(text, "WantedBy").contains(&"multi-user.target".to_owned()),
            "{text}"
        );
        assert!(!text.replace("$$", "").contains('$'), "{text}");
        assert_eq!(
            link(
                &rootfs,
                &format!("{DIRECTORY}/multi-user.target.wants/{name}")
            ),
            Some(beside(name))
        );
    }
    // The check says its verdict done itself, heard by systemd from its
    // main process alone (roadmap M24.107): a start systemd counts done
    // before it is a failed one. So it opens the one local socket it tells
    // systemd over, behind a `/run` of its own that shows it the notify
    // socket and the time service's directory, whose unit it starts after,
    // in a user namespace of its own (decision 0327); the raise, a oneshot
    // of three commands, none.
    for line in [
        "Type=notify",
        "NotifyAccess=main",
        "RemainAfterExit=yes",
        "TimeoutStartSec=300s",
        "RestrictAddressFamilies=AF_UNIX",
        "PrivateUsers=yes",
        "TemporaryFileSystem=/run:noexec",
    ] {
        assert!(has(&floor, line), "{line}:\n{floor}");
    }
    assert_eq!(
        values(&floor, "BindReadOnlyPaths"),
        ["/run/systemd/notify", "-/run/atomos-time"],
        "{floor}"
    );
    assert_eq!(
        listed(&floor, "After"),
        [atomos_config::schema::time::SYNCHRONISER_UNIT],
        "{floor}"
    );
    assert_eq!(
        Some(std::path::Path::new(units::TIME_RECORDS)),
        std::path::Path::new(atomos_time_record::FILE).parent()
    );
    for line in [
        "Type=oneshot",
        "RemainAfterExit=yes",
        "RestrictAddressFamilies=none",
    ] {
        assert!(has(&raise, line), "{line}:\n{raise}");
    }
    for directive in ["PrivateUsers=", "TemporaryFileSystem=/run", "NotifyAccess="] {
        assert!(!raise.contains(directive), "{directive}:\n{raise}");
    }
    assert!(has(&raise, "DefaultDependencies=no"), "{raise}");
    assert_eq!(listed(&raise, "Requisite"), [FLOOR]);
    assert!(listed(&raise, "Requires").is_empty(), "{raise}");
    assert_eq!(
        listed(&raise, "After"),
        [FLOOR, "boot-complete.target", "systemd-bless-boot.service"]
    );
    assert_eq!(listed(&raise, "Conflicts"), ["shutdown.target"]);
    assert_eq!(listed(&raise, "Before"), ["shutdown.target"]);
    assert_eq!(
        commands(&raise, "ExecCondition"),
        [
            inside(words(&[PROGRAM, "marked-good"])),
            inside(words(&["/usr/lib/atomos/atomos-time", "wait", "300"]))
        ]
    );
    assert!(!raise.contains("wait 120"), "{raise}");
}

/// Requirement: decision 0094 as amended 2026-12-31, the coordinator's
/// answer (d) to 03-ledgergeneration -- the first start of an installation
/// lays atomos's NV indices where the installation's mark is on the ESP,
/// and never in atomos Setup; before anything that is not atomos's runs --
/// with no default dependencies, before `sysinit.target`, which every unit
/// of systemd's default dependencies comes after -- and before the
/// minimum's read and the keyring; after the TPM's device and every unit of systemd's that
/// measures into a PCR or makes the storage key; confined, the ESP its one
/// writable place, where the mark is taken away. Technique: inspection of
/// the unit as written, on a machine pushed to and on one that is not.
/// Oracle: systemd.unit(5)'s ordering, read off the lines.
#[test]
fn the_first_start_lays_the_indices_before_anything_that_is_not_atomos_s_runs() {
    for pushed in [true, false] {
        let rootfs = written(true, pushed);
        let lay = unit(&rootfs, LAY);
        assert_confined(LAY, &lay);
        assert_eq!(
            commands(&lay, "ExecStart"),
            [inside(words(&[PROGRAM, "floor", "lay"]))]
        );
        for line in [
            "DefaultDependencies=no",
            "Type=oneshot",
            "ConditionPathExists=/efi/EFI/ATOMOS/NV.NEW",
            "DeviceAllow=/dev/tpmrm0 rw",
            "ReadWritePaths=/efi",
        ] {
            assert!(has(&lay, line), "{line}:\n{lay}");
        }
        let (directive, value) = crate::systemd::outside_setup();
        assert!(has(&lay, &format!("{directive}={value}")), "{lay}");
        let before = listed(&lay, "Before");
        for unit in [
            "sysinit.target",
            FLOOR,
            atomos_config::schema::vault::KEYRING_UNIT,
        ] {
            assert!(before.contains(&unit.to_owned()), "{unit}:\n{lay}");
        }
        let after = listed(&lay, "After");
        for unit in std::iter::once("tpm2.target").chain(crate::systemd::EARLY_TPM_UNITS) {
            assert!(after.contains(&unit.to_owned()), "{unit}:\n{lay}");
        }
        assert_eq!(
            link(&rootfs, &format!("{DIRECTORY}/sysinit.target.wants/{LAY}")),
            Some(beside(LAY))
        );
    }
}

/// Verifies: REQ-VAULT-363, REQ-TPM-22. Requirement: decision 0094 as
/// amended 2026-12-31 -- the lay is written on every machine whose indices
/// are laid, by the condition `atomos test` stands in for the lay by
/// (`atomos_test_image::fitting::lays_indices`): one that takes updates,
/// and one that takes none whose vault opens at boot -- its keyring holds
/// the device vault to its anchor --, `atomos-update` carried for it; and
/// on no other. Technique: partition -- a machine signed for, one unsigned
/// with a vault that opens at boot, one with neither. Oracle:
/// specification: the steps' declared places, and the unit the lay's own
/// step writes.
#[test]
fn the_lay_is_written_wherever_a_test_stands_in_for_it_and_nowhere_else() {
    // A place is said without its leading slash (`Place::path`).
    let path = format!("{DIRECTORY}/{LAY}");
    let path = path.trim_start_matches('/');
    let planned = |config: &Config| {
        Updates
            .steps(config, &Generated::default())
            .expect("planned")
    };
    let declares = |steps: &[atomos_modulekit::step::Step]| {
        steps.iter().any(|step| {
            matches!(&step.writes, Some(atomos_modulekit::effects::Places::These(places))
                if places.iter().any(|place| matches!(place, atomos_modulekit::effects::Place::Path(written) if *written == path)))
        })
    };
    // A vault opens only where something references a secret in it: here
    // the DynDNS key.
    let vaulted = atomos_config::recommended::on(
        "domain: office.example.com\nnetworks:\n  - name: wan\n    internet: exposed\n",
        "networks:\n  - network: wan\nvault:\n  unlock: passphrase\ndyndns:\n  rfc2136: \
             ns1.example.net\n  key_name: office-update.example.net\n  key: vault:tsig\n",
    )
    .expect("it reads");
    let neither = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    assert!(vaulted.published.is_none() && vaulted.vault_opened_at_boot().is_some());
    assert!(neither.published.is_none() && neither.vault_opened_at_boot().is_none());
    for (config, laid) in [
        (&machine(false, false), true),
        (&vaulted, true),
        (&neither, false),
    ] {
        assert_eq!(declares(&planned(config)), laid, "{:?}", config.name);
        assert_eq!(
            Updates.runs(config, &atomos_programs::UPDATE),
            laid,
            "{:?}",
            config.name
        );
    }
    // Where the machine takes no updates, a step of its own writes the lay
    // alone, as the updater's units write it.
    let step = planned(&vaulted)
        .into_iter()
        .find(|step| step.inputs.contains_key(super::super::LAYS))
        .expect("the lay's own step");
    let mut image = Rootfs::new();
    let (sources, written) = (Sources::new("."), Written::default());
    Updates
        .run(
            &step,
            &mut Build {
                image: &mut image,
                sources: &sources,
                sandbox: &Refusing,
                written: &written,
            },
        )
        .expect("written");
    let lay = unit(&image, LAY);
    assert_eq!(
        commands(&lay, "ExecStart"),
        [inside(words(&[PROGRAM, "floor", "lay"]))]
    );
    assert_eq!(
        link(&image, &format!("{DIRECTORY}/sysinit.target.wants/{LAY}")),
        Some(beside(LAY))
    );
}

/// What the writer and the reporter judge by.
///
/// Requirement: decision 0078 (as amended 2026-12-23) -- the writer
/// judges by what the minimum's units read, after them, shown it
/// read-only, and never reaches the TPM; the report says the same, after
/// the read. Of `/run` each is shown exactly what it reads there: the
/// root hash the system was verified against is read from `/sys`, which
/// every unit sees read-only (`ProtectKernelTunables=yes`), not from
/// `/run`. Technique: specification-based checks of the lists and the
/// paths shown, each list whole. Oracle: decision 0078, measurement 0227
/// and systemd.exec(5) (`BindReadOnlyPaths=` with `-`, a path that may be
/// missing).
#[test]
fn the_writer_judges_by_the_minimum_after_its_units_and_never_reaches_the_tpm() {
    let rootfs = written(true, true);
    let (pushed, reporter) = (unit(&rootfs, &writer("b")), unit(&rootfs, REPORTER));
    let after = listed(&pushed, "After");
    for unit in [FLOOR, RAISE] {
        assert!(
            after.iter().any(|written| written == unit),
            "{unit}: {pushed}"
        );
    }
    assert_eq!(listed(&reporter, "After"), [FLOOR]);
    assert_eq!(
        values(&pushed, "BindReadOnlyPaths"),
        // The brake's directory bound without a `-`: the unit that
        // makes it is required (decision 0327 as amended 2026-12-28).
        [
            "-/run/atomos-update-floor",
            "-/run/atomos-update-hardware",
            "/run/atomos-brake",
            "/dev",
        ],
        "{pushed}"
    );
    assert_eq!(
        values(&reporter, "BindReadOnlyPaths"),
        // And the reasons a writer left, with the version written and
        // its deadline, which the report says is pending (M9.63); the
        // restart's wait's mark, there only while it waits, and the
        // journal in memory its last words may be in where it does not
        // (the coordinator's choice A of 2027-01-01).
        [
            "-/run/atomos-update-floor",
            "-/run/atomos-update-restart",
            "-/run/atomos-update-waiting",
            "-/run/log/journal",
        ],
        "{reporter}"
    );
    for text in [&pushed, &reporter] {
        assert!(has(text, "TemporaryFileSystem=/run:noexec"), "{text}");
        assert!(has(text, "ProtectKernelTunables=yes"), "{text}");
        assert!(!text.contains("tpmrm0"), "{text}");
    }
}

/// A machine updated by stick alone.
///
/// Requirement: decision 0098 -- `updates.reachable_from: []` keeps the
/// minimum read and raised, the fallback, its deadline and the reboot it
/// starts, and the hardware's record, and writes no socket, writer, clock
/// or report. Technique: boundary value -- the empty list -- against the
/// units a pushed machine has. Oracle: decision 0098.
#[test]
fn a_machine_updated_by_stick_alone_keeps_the_minimum_and_listens_for_no_push() {
    let rootfs = written(true, false);
    let units: Vec<&String> = rootfs
        .entries()
        .keys()
        .filter(|path| path.starts_with(&DIRECTORY[1..]))
        .collect();
    for kept in [FLOOR, RAISE, FALLBACK, FALLBACK_TIMER, REBOOT, HARDWARE] {
        assert!(
            units.iter().any(|path| path.ends_with(&format!("/{kept}"))),
            "{kept}: {units:?}"
        );
    }
    for absent in [
        "push",
        "report",
        "receive",
        BRAKE_CLOCK,
        BRAKE_KEEP,
        BRAKE_KEEP_TIMER,
        "sockets.target",
    ] {
        assert!(
            !units.iter().any(|path| path.contains(absent)),
            "{absent}: {units:?}"
        );
    }
}

/// The counter the claims read.
///
/// Requirement: decision 0078 -- the claims of the configuration, which
/// cannot reach `atomos-image`, read the epoch the units count by, and the files the minimum's read leaves where it leaves them.
/// Technique: equality of each claimed constant to the counter's. Oracle:
/// `atomos_image::floor`, the counter's own definition.
#[test]
fn the_claim_reads_the_counter_the_units_keep() {
    use atomos_config::schema::update as claimed;
    use atomos_image::floor as kept;
    assert_eq!(claimed::FLOOR_EPOCH_DAY, kept::EPOCH_DAY);
    for (claim, file) in [
        (claimed::FLOOR_READ_COUNT, kept::COUNT),
        (claimed::FLOOR_READ_RECORD, kept::proven::VALUE),
        (claimed::FLOOR_READ_NO_RECORD, kept::proven::ABSENT),
        (
            claimed::FLOOR_READ_RECORD_UNWRITTEN,
            kept::proven::UNWRITTEN,
        ),
        (claimed::FLOOR_READ_RECORD_UNBOUND, kept::proven::UNBOUND),
        (claimed::FLOOR_READ_COUNT_REFUSED, kept::FAILED),
        (claimed::FLOOR_READ_RECORD_REFUSED, kept::proven::FAILED),
    ] {
        assert_eq!(claim, format!("{}/{file}", kept::DIRECTORY));
    }
}

/// Requirement: decisions 0098 and 0207 -- the claims of the configuration,
/// which cannot reach `atomos-time`, tell a clock not set from a reading
/// refused by the status its wait ends with. Technique: equality of the
/// claimed status to the program's. Oracle: `atomos_time::program::NOT_YET`, the
/// wait's own definition.
#[test]
fn the_claim_reads_the_status_the_wait_ends_with() {
    assert_eq!(
        atomos_config::schema::time::NOT_YET,
        atomos_time::program::NOT_YET
    );
}

/// The hardware's record.
///
/// Requirement: decision 0099 and the review of 2026-12-17, H4 -- the
/// hardware is read by a unit of its own, in the machine's network
/// namespace with no IP and the whole baseline kept, `ProcSubset=pid` among
/// it, on every machine, pushed to or not, never held back by systemd's
/// limit of starts; every writer wants it and reads its record read-only.
/// Technique: equivalence partitioning over pushed and not. Oracle:
/// decision 0099 and systemd.unit(5) (`StartLimitIntervalSec=0`).
#[test]
fn the_hardware_is_read_where_it_is_seen_and_shown_the_writer_read_only() {
    for pushed in [false, true] {
        let rootfs = written(true, pushed);
        let hardware = unit(&rootfs, HARDWARE);
        assert_confined(HARDWARE, &hardware);
        assert_eq!(listed(&hardware, "After"), [FLOOR]);
        assert_eq!(
            commands(&hardware, "ExecStart"),
            [inside(words(&[PROGRAM, "hardware"]))]
        );
        for line in [
            "StartLimitIntervalSec=0",
            "Type=oneshot",
            "RuntimeDirectory=atomos-update-hardware",
            "RuntimeDirectoryPreserve=yes",
            "IPAddressDeny=any",
            "PrivatePIDs=yes",
            "WantedBy=multi-user.target",
            // The kernel's command line, which ProcSubset=pid hides
            // from it, read by its manager as it starts it.
            "LoadCredential=kernel-command-line:/proc/cmdline",
        ] {
            assert!(has(&hardware, line), "{line}:\n{hardware}");
        }
        assert!(!hardware.contains("PrivateNetwork"), "{hardware}");
        assert!(
            values(&hardware, "RestrictAddressFamilies")
                .iter()
                .all(|families| !families.contains("AF_INET")),
            "{hardware}"
        );
        if pushed {
            let recorded = format!(
                "BindReadOnlyPaths=-{}",
                atomos_hardware::inventory::RECORDED
            );
            for slot in SLOTS {
                let text = unit(&rootfs, &writer(slot));
                assert!(listed(&text, "Wants").iter().any(|unit| unit == HARDWARE));
                assert!(listed(&text, "After").iter().any(|unit| unit == HARDWARE));
                assert!(has(&text, &recorded), "{text}");
            }
        }
    }
}

/// A machine whose clock nothing can set.
///
/// Requirement: decisions 0078 and 0098 -- nothing the machine reaches can
/// set its clock: the minimum's check and the raise ask the kernel once,
/// where a machine whose clock something can set waits -- the check where
/// its verdict needs the clock alone, told so by its word -- and the
/// brake's keeper is told so; every other file is the same, its patience
/// the one difference. Technique: differential comparison of the two
/// images file by file. Oracle: decision 0078 (two minutes; five
/// minutes).
#[test]
fn a_machine_nothing_can_set_the_clock_of_asks_once_and_waits_for_nothing() {
    let (waiting, asking) = (written(true, true), written(false, true));
    let files = |rootfs: &Rootfs| -> BTreeMap<String, Content> {
        rootfs
            .entries()
            .iter()
            .map(|(path, entry)| (path.clone(), entry.content.clone()))
            .collect()
    };
    let (waits, asks) = (files(&waiting), files(&asking));
    assert_eq!(
        waits.keys().collect::<Vec<_>>(),
        asks.keys().collect::<Vec<_>>()
    );
    for (path, waited) in &waits {
        // The keeper differs too: told that nothing sets the clock. The
        // check's profile is laid nowhere: its unit is not enforced (the
        // block enforcedonly).
        let asks_the_clock = [FLOOR, RAISE, BRAKE_KEEP]
            .iter()
            .any(|unit| *path == format!("{}/{unit}", &DIRECTORY[1..]));
        assert_eq!(waited != &asks[path], asks_the_clock, "{path}");
    }
    assert_eq!(
        commands(&unit(&asking, FLOOR), "ExecStart")[0],
        inside(words(&[PROGRAM, "floor", "check", "unsettable"]))
    );
    assert_eq!(
        commands(&unit(&asking, RAISE), "ExecCondition")[1],
        inside(words(&["/usr/lib/atomos/atomos-time", "wait", "0"]))
    );
}

/// The words `text` starts the program with wherever it names it: each
/// word after [`PROGRAM`] on its line up to the first that is not one
/// -- what a shell's `)`, `;` or quote ends.
fn programs_started(text: &str) -> Vec<Vec<String>> {
    text.match_indices(PROGRAM)
        .map(|(at, _)| {
            let mut words = Vec::new();
            let rest = &text[at + PROGRAM.len()..];
            let line = rest.split('\n').next().unwrap_or_default();
            for token in line.split_whitespace() {
                let word: String = token
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '%'))
                    .collect();
                let whole = word.len() == token.len();
                if !word.is_empty() {
                    words.push(word);
                }
                if !whole {
                    break;
                }
            }
            words
        })
        .collect()
}

/// Whether `words` start the program in `mode`: each word its own, or
/// any where the mode names one its starter gives (`<slot>`).
fn in_mode(words: &[String], mode: &atomos_update::program::Mode) -> bool {
    words.len() == mode.words().len()
        && words
            .iter()
            .zip(mode.words())
            .all(|(word, named)| named.starts_with('<') || word == named)
}

/// Requirement: decisions 0067, 0078, 0097, 0098 and 0099 -- every way
/// `atomos-update` is started is a mode it has, and every mode it has is
/// started by a unit or a rule the step writes, or is a person's: no
/// mode is left that nothing starts, and no unit starts one the program
/// does not have; and decision 0207's -- a mode that reads whether the
/// clock is set is let read it by the unit that starts it, a provider's
/// unit by its declaration (`reads_clocks`). Technique: the closure of the two sets over every file
/// the step writes, on a machine pushed to, one taken by stick alone and
/// a server of a cluster, the check of the version's own networks, and
/// the units of the telemetry module's providers that start it.
/// Oracle: the program's own list of its modes, by which it dispatches
/// (`atomos_update::program::MODES`), and who it says starts each -- a
/// udev rule (`*.rules`) or a unit, as the file that starts it is one.
#[test]
fn every_mode_of_the_program_is_started_by_a_unit_a_rule_or_a_person_and_none_else() {
    use atomos_update::program::{MODES, Starter};
    let mut started: Vec<(String, Vec<String>)> = Vec::new();
    // Each unit's text, by its path: a mode that reads the clocks is let
    // read them by the unit that starts it.
    let mut texts: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    // The check of the version's own networks, which a step of its own
    // writes where the machine binds one to a card.
    let mut checking = Rootfs::new();
    crate::systemd::install(
        &mut checking,
        crate::updates::ID,
        &units::networks("lan:a-uuid"),
    )
    .expect("the check written");
    for rootfs in [
        written(true, true),
        written(true, false),
        // Where nothing can set the clock as well: the keeper is told so.
        written(false, true),
        written_of(&clustered()),
        checking,
    ] {
        for (path, entry) in rootfs.entries() {
            let Content::File(bytes) = &entry.content else {
                continue;
            };
            // A profile names the program it confines, and starts none.
            if path.starts_with("etc/apparmor.d/") {
                continue;
            }
            let text = String::from_utf8_lossy(bytes);
            started.extend(
                programs_started(&text)
                    .into_iter()
                    .map(|words| (path.clone(), words)),
            );
            texts.insert(path.clone(), text.into_owned());
        }
    }
    // The telemetry module's instances of a provider of
    // `io.systemd.Metrics`, each started by the command its row names
    // (`atomos_config::schema::telemetry::PROVIDERS`): the brake's.
    started.extend(
        atomos_config::schema::telemetry::PROVIDERS
            .iter()
            .filter_map(|provider| {
                let (program, words) = provider.command.split_first()?;
                (*program == PROGRAM).then(|| {
                    (
                        format!("etc/systemd/system/{}@.service", provider.unit),
                        words.iter().map(|word| (*word).to_owned()).collect(),
                    )
                })
            }),
    );
    let starting = |path: &str| {
        if std::path::Path::new(path)
            .extension()
            .is_some_and(|extension| extension == "rules")
        {
            Starter::Udev
        } else {
            Starter::Unit
        }
    };
    for (path, words) in &started {
        assert!(
            MODES
                .iter()
                .any(|mode| mode.starter() == starting(path) && in_mode(words, mode)),
            "/{path} starts the program as {words:?}, which is no mode of its {:?}",
            starting(path)
        );
        // A mode that reads whether the clock is set (`clock_adjtime`) is
        // let read it by its unit, and a provider's unit is declared so.
        let reads = MODES
            .iter()
            .any(|mode| in_mode(words, mode) && mode.reads_clocks());
        let provider = atomos_config::schema::telemetry::PROVIDERS
            .iter()
            .find(|provider| path.ends_with(&format!("/{}@.service", provider.unit)));
        match (provider, texts.get(path)) {
            (Some(provider), _) => assert_eq!(provider.reads_clocks, reads, "/{path}"),
            (None, Some(text)) if reads && starting(path) == Starter::Unit => assert!(
                has(text, "SystemCallFilter=@clock") && !has(text, "ProtectClock=yes"),
                "/{path} starts {words:?}, which reads the clocks:\n{text}"
            ),
            _ => {}
        }
    }
    for mode in MODES {
        let by_us = started
            .iter()
            .any(|(path, words)| starting(path) == mode.starter() && in_mode(words, mode));
        assert_eq!(
            by_us,
            mode.starter() != Starter::Person,
            "{:?}, started by {:?}",
            mode.words(),
            mode.starter()
        );
    }
}

/// Every unit the updater's units pull in.
///
/// Requirement: decision 0098 -- a unit required that the image does not
/// carry fails every start of the unit that requires it, as
/// `systemd-time-wait-sync` did, which ships in the timesyncd no atomos
/// image carries; ordering alone needs none. Technique: closure
/// check over every directive that pulls a unit in, the drop-ins' among
/// them. Oracle: systemd.unit(5) (`Requires=`, `Wants=`, `BindsTo=`,
/// `Requisite=`, `Upholds=`, `OnSuccess=`, `OnFailure=`, a template's
/// instance) and systemd.timer(5) (`Unit=`).
#[test]
fn every_unit_the_updater_s_units_require_or_want_is_one_it_writes_or_systemd_s() {
    let rootfs = written(true, true);
    let under = format!("{}/", &DIRECTORY[1..]);
    let files: Vec<(&str, String)> = rootfs
        .entries()
        .iter()
        .filter_map(|(path, entry)| match &entry.content {
            Content::File(bytes) => Some((
                path.strip_prefix(under.as_str())?,
                String::from_utf8(bytes.clone()).expect("text"),
            )),
            _ => None,
        })
        .collect();
    let written: Vec<&str> = files
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| !name.contains('/'))
        .collect();
    // systemd's own, and the vault's gate, which the keyring module
    // writes wherever the keyring gives a credential (Q-499).
    let systemd_s = [
        "sysinit.target",
        "tpm2.target",
        "dev-tpmrm0.device",
        atomos_config::schema::vault::OPENED_UNIT,
    ];
    // The one loader of profiles, which the profile compiler writes
    // wherever a unit's profile is enforced: the restart's wait's.
    let loader = format!(
        "{}.service",
        atomos_program_manifest::facts::PROFILES_LOADER
    );
    let pulling = [
        "Requires",
        "Wants",
        "BindsTo",
        "Requisite",
        "Upholds",
        "OnSuccess",
        "OnFailure",
        "Unit",
    ];
    for (name, text) in &files {
        for needed in pulling.iter().flat_map(|directive| listed(text, directive)) {
            // An instance is its own file where one is written -- the
            // receiver's socket on each interface -- and else its
            // template's.
            let template = match (needed.split_once('@'), needed.rsplit_once('.')) {
                (Some((template, _)), Some((_, kind))) => format!("{template}@.{kind}"),
                _ => needed.clone(),
            };
            assert!(
                [needed.as_str(), template.as_str()].iter().any(|file| {
                    written.contains(file) || systemd_s.contains(file) || *file == loader
                }),
                "{name} needs {needed}, which the image may not carry"
            );
        }
    }
}
