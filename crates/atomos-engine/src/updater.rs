// SPDX-License-Identifier: Apache-2.0

//! `atomos-update` put into the image of a machine an administrator signs
//! versions for (decisions 0067 and 0098): the program, the units that run
//! it -- written by [`crate::build`], where every unit atomos writes for
//! root is -- and the udev rules that link the slots.

use atomos_config::schema::Config;
use atomos_config::schema::update::{
    CHECK_FALLS_BACK, FALLBACK_TIMER, FLOOR, HARDWARE, ON_TRIAL, PROGRAM, RAISE, RECEIVER_SOCKET,
    REPORT_SOCKET, RESCUED_ON_TRIAL, SLOT_LINKS, SLOT_RULES, SLOTS, push_socket,
};
use atomos_modulekit::rootfs::Rootfs;

use crate::build::{Error, UNITS};
use crate::deliver;

/// `atomos-update` written, with the units that run it (decisions 0067 and
/// 0098), for a machine an administrator signs versions for: everyone's to
/// run, as the receiver runs it as an account of its own, and linked
/// against the image's own libraries (decision 0039). The units are written by the
/// build ([`crate::build::updater_units`]) rather than through the unit
/// module, as the keyring's are: the writer is root, which the unit module
/// offers no service of, on purpose (§12); each carries the baseline by
/// what it is written with instead. With them the
/// udev rules that link the slots by where they lie, which each of the
/// writer's instances is allowed by, and what `atomos-init` lays over a
/// unit that stops the machine on a boot that is counted
/// ([`crate::build::ON_TRIAL`]), and over emergency and rescue mode
/// ([`crate::build::rescued_on_trial`]). The `updates` module writes what the
/// program is told, and the packages it needs.
/// Nothing for a machine nobody signs for; a program handed for the one and
/// missing for the other is the caller's mistake, said.
pub(crate) fn written(
    config: &Config,
    rootfs: &mut Rootfs,
    update: Option<&[u8]>,
) -> Result<(), Error> {
    let program = match (config.published.is_some(), update) {
        (true, Some(program)) => program,
        (false, None) => return Ok(()),
        (takes, _) => return Err(Error::Update(takes)),
    };
    deliver::loadable(rootfs, program, "atomos-update")?;
    let tree = |error| Error::Updater(Box::new(error));
    rootfs.write(PROGRAM, program, 0o755).map_err(tree)?;
    let pushed = config.receives_pushes();
    let settable = atomos_config::schema::time::settable(config);
    let units = crate::build::updater_units(pushed, settable)
        .into_iter()
        .map(|(name, text)| (format!("{UNITS}/{name}"), text));
    for (path, text) in units.chain([(SLOT_RULES.to_owned(), slot_rules())]) {
        let text = format!(
            "# Written by atomos: updates (decision 0067).\n\
             # Changes here are replaced on the next build; change the configuration instead.\n\
             {text}"
        );
        rootfs.write(&path, text.as_bytes(), 0o644).map_err(tree)?;
    }
    rootfs
        .write(ON_TRIAL, crate::build::ON_TRIAL.as_bytes(), 0o644)
        .map_err(tree)?;
    rootfs
        .write(
            RESCUED_ON_TRIAL,
            crate::build::rescued_on_trial().as_bytes(),
            0o644,
        )
        .map_err(tree)?;
    // The fallback's timer by the boot's target, not the timers': it waits
    // for the vault, which the timers' target is not to. The minimum
    // version's units on every boot -- the one that reads it a check of
    // `boot-complete.target` too (decision 0078), as `systemctl enable`
    // makes a unit's `RequiredBy=` -- the hardware's (decision 0099), and,
    // where the receiver runs, its
    // socket and each socket it hands a push or a report to, with the
    // sockets'.
    let sockets = SLOTS
        .into_iter()
        .map(push_socket)
        .chain([REPORT_SOCKET.to_owned(), RECEIVER_SOCKET.to_owned()])
        .filter(|_| pushed)
        .map(|socket| ("sockets.target.wants", socket));
    for (wanted, unit) in [
        ("multi-user.target.wants", FALLBACK_TIMER),
        ("multi-user.target.wants", FLOOR),
        ("boot-complete.target.requires", FLOOR),
        ("multi-user.target.wants", RAISE),
        ("multi-user.target.wants", HARDWARE),
    ]
    .map(|(wanted, unit)| (wanted, unit.to_owned()))
    .into_iter()
    .chain(sockets)
    {
        rootfs
            .link(&format!("{UNITS}/{wanted}/{unit}"), &format!("../{unit}"))
            .map_err(tree)?;
    }
    checks_fall_back(rootfs).map_err(tree)
}

/// Each check of the boot's assessment -- every unit `boot-complete.target`
/// requires, the modules' and the minimum version's alike -- given a
/// drop-in, [`CHECK_FALLS_BACK`] ([`crate::build::check_falls_back`]),
/// that starts the fallback unit where it fails:
/// a version on trial whose check failed, and restarts no more, starts
/// again at once, a try counted off, rather than wait out the trial window
/// for nothing (decision 0078). The fallback's own condition leaves a
/// version marked good running, its unit failed the alert. A unit fails
/// once its `Restart=` gave up, by the modules' `RestartMode=direct`
/// (`atomos_modules::systemd::boot_critical`): a failure it mends is no
/// fallback.
fn checks_fall_back(rootfs: &mut Rootfs) -> Result<(), atomos_modulekit::rootfs::Error> {
    let requires = format!("{}/boot-complete.target.requires/", &UNITS[1..]);
    let checks: Vec<String> = rootfs
        .entries()
        .keys()
        .filter_map(|path| path.strip_prefix(&requires))
        .map(str::to_owned)
        .collect();
    for check in checks {
        rootfs.write(
            &format!("{UNITS}/{check}.d/{CHECK_FALLS_BACK}"),
            crate::build::check_falls_back().as_bytes(),
            0o644,
        )?;
    }
    Ok(())
}

/// The udev rules that link the two slots' partitions of the disk the
/// machine started from under [`SLOT_LINKS`] by where they lie -- the
/// names the writer's instances are allowed by. A partition's own name
/// says the same, but so does that of any disk of atomos plugged in beside
/// it: `atomos-update slot-of` says which a device is, of the disk the
/// verified root reads alone, and is asked of the partitions of a root's
/// and a root verity's type alone.
fn slot_rules() -> String {
    use atomos_image::gpt::Kind;
    let (root, verity) = (
        Kind::Root.guid().written(),
        Kind::RootVerity.guid().written(),
    );
    let links = SLOT_LINKS.trim_start_matches("/dev/");
    format!(
        "ACTION==\"remove\", GOTO=\"atomos_slots_end\"\n\
         SUBSYSTEM!=\"block\", GOTO=\"atomos_slots_end\"\n\
         ENV{{DEVTYPE}}==\"partition\", ENV{{ID_PART_ENTRY_TYPE}}==\"{root}|{verity}\", \
         IMPORT{{program}}=\"{PROGRAM} slot-of %k\"\n\
         ENV{{ATOMOS_SLOT}}==\"?*\", SYMLINK+=\"{links}/$env{{ATOMOS_SLOT}}\"\n\
         LABEL=\"atomos_slots_end\"\n"
    )
}

#[cfg(test)]
mod tests {
    //! `atomos-update`, put into the image of a machine an administrator
    //! signs versions for (decisions 0067 and 0098).

    use atomos_config::schema::update::{
        BRAKE_CLOCK, CHECK_FALLS_BACK, CLOCK, FLOOR, ON_TRIAL, PROGRAM, Published, RAISE,
        RESCUED_ON_TRIAL, clock_wait,
    };
    use atomos_modulekit::rootfs::Rootfs;

    use crate::build::{Error, UPDATE_CONFINED};
    use crate::updater::written as updater_written;

    /// A program that needs nothing to start, as far as anything asks: a
    /// 64-bit ELF for x86-64 with no program headers -- as the build's own
    /// tests hand the keyring's and `atomos-dyndns`'s.
    fn program() -> Vec<u8> {
        let mut out = vec![0u8; 0x40];
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[0x10..0x12].copy_from_slice(&3u16.to_le_bytes());
        out[0x12..0x14].copy_from_slice(&62u16.to_le_bytes());
        out[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes());
        out[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        out
    }

    /// The updater written for `gw`, a virtual machine -- whose hypervisor's
    /// clock may set its clock, so that its units wait for chrony as long as
    /// they may ([`atomos_config::schema::time::settable`]) -- signed for
    /// where `published`.
    fn written(published: bool, update: Option<&[u8]>) -> Result<Rootfs, Error> {
        let mut config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "target: vm\n")
            .expect("it reads");
        assert!(atomos_config::schema::time::settable(&config));
        if published {
            pushed_to(&mut config);
        }
        let mut rootfs = Rootfs::new();
        updater_written(&config, &mut rootfs, update).map(|()| rootfs)
    }

    /// `config` made a machine of a project that admits an administrator
    /// (decision 0098), on a network the project runs -- its own, which it
    /// provides -- and its vault opened at boot and so giving the receiver
    /// its key: every unit of the updater's.
    fn pushed_to(config: &mut atomos_config::schema::Config) {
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
            recovery: None,
            brake: atomos_brake::limits::Limits::default(),
        });
        // The vault, and the network versions are pushed from, as a
        // machine's file says them, which reads alone.
        let written = atomos_config::project::machine(
            "gw.atomos.yaml",
            "vault:\n  unlock: passphrase\nupdates: { reachable_from: [lan] }\n",
        )
        .expect("it reads");
        config.vault = written.vault;
        config.updates = written.updates;
    }

    #[test]
    fn a_machine_that_takes_updates_carries_atomos_update_for_everyone_to_run() {
        let program = program();
        let rootfs = written(true, Some(&program)).expect("written");
        assert_eq!(rootfs.read(PROGRAM), Some(&program[..]));
        assert_eq!(
            rootfs.entries().get(&PROGRAM[1..]).map(|entry| entry.mode),
            Some(0o755)
        );
        // Its units, each with the baseline, none with the network.
        let unit = |name: &str| unit_of(&rootfs, name);
        let (reboot, reporter) = (
            unit("atomos-update-reboot@.service"),
            unit("atomos-update-report@.service"),
        );
        for (slot, other) in [("a", "b"), ("b", "a")] {
            let writer = unit(&format!("atomos-update-push-{slot}@.service"));
            for text in [&writer, &reboot, &reporter] {
                assert!(text.ends_with(UPDATE_CONFINED), "{text}");
                assert!(text.contains("\nPrivateNetwork=yes\nIPAddressDeny=any\n"));
            }
            // Started for a connection, which it reads and answers on; a
            // refusal a success, as the program ends it.
            let commands: Vec<&str> = writer
                .lines()
                .filter(|line| line.starts_with("Exec") || line.starts_with("Standard"))
                .collect();
            assert_eq!(
                commands,
                [
                    format!("ExecStart=/usr/lib/atomos/atomos-update take {slot}"),
                    "StandardInput=socket".to_owned(),
                    "StandardOutput=socket".to_owned(),
                    "StandardError=journal".to_owned(),
                ]
            );
            assert!(writer.contains("\nSuccessExitStatus=3\n"), "{writer}");
            // The writer sees no socket of systemd's or chrony's in /run --
            // nothing of the writer's runs outside its sandbox: its /run is
            // empty for such a command too (stage 3 at 0ee0371e).
            assert!(writer.contains("\nTemporaryFileSystem=/run\n"), "{writer}");
            assert!(!writer.contains("=+"), "{writer}");
            // Its own slot's two partitions, neither the other's nor the
            // disk.
            let allowed: Vec<&str> = writer
                .lines()
                .filter_map(|line| line.strip_prefix("DeviceAllow="))
                .collect();
            assert_eq!(
                allowed,
                [
                    format!("/dev/disk/atomos/{slot} rw"),
                    format!("/dev/disk/atomos/{slot}-verity rw"),
                ],
                "{writer}"
            );
            assert!(
                !writer.contains(&format!("/dev/disk/atomos/{other}")),
                "{writer}"
            );
            assert!(writer.contains("\nDevicePolicy=closed\n"));
            // The machine started again by the unit its success starts, an
            // instance of the writer's own, which reads what it ended with.
            assert!(writer.contains("\nOnSuccess=atomos-update-reboot@%p-%i.service\n"));
            // Its socket: the receiver's account's alone, one push at a time,
            // listened on from the sockets' target.
            let socket = unit(&format!("atomos-update-push-{slot}.socket"));
            assert!(
                socket.contains(&format!(
                    "\nListenStream=/run/atomos-update/push-{slot}\nAccept=yes\n"
                )),
                "{socket}"
            );
            assert!(
                socket.contains(
                    "\nSocketUser=atomos-receive\nSocketGroup=atomos-receive\nSocketMode=0600\n\
                     DirectoryMode=0755\nMaxConnections=1\n"
                ),
                "{socket}"
            );
            assert!(rootfs.entries().contains_key(&format!(
                "etc/systemd/system/sockets.target.wants/atomos-update-push-{slot}.socket"
            )));
        }
    }

    #[test]
    fn the_receiver_runs_as_its_own_account_with_no_capability_on_the_connection_alone() {
        // Decision 0098: a connection on the receiver's port starts an
        // instance of its own, as an account with no capability, in a
        // network namespace with no interface but the loopback -- the
        // connection systemd handed it, and the Unix sockets it hands that
        // on to, are all it reaches -- given the key the project made for it
        // by the keyring.
        let program = program();
        let rootfs = written(true, Some(&program)).expect("written");
        let socket = unit_of(&rootfs, "atomos-update-receive.socket");
        assert!(
            socket.contains(
                "\nListenStream=7443\nAccept=yes\n# So many at once, and so many from one \
                 address: no address holds\n# the receiver for everybody else.\n\
                 MaxConnections=16\nMaxConnectionsPerSource=4\n"
            ),
            "{socket}"
        );
        assert!(
            rootfs.entries().contains_key(
                "etc/systemd/system/sockets.target.wants/atomos-update-receive.socket"
            )
        );
        let receiver = unit_of(&rootfs, "atomos-update-receive@.service");
        for line in [
            "ExecStart=/usr/lib/atomos/atomos-update receive",
            "StandardInput=socket",
            "User=atomos-receive",
            "Group=atomos-receive",
            "LoadCredential=receiver.key:/run/atomos-keyring/give",
            "PrivateNetwork=yes",
            "IPAddressDeny=any",
            "RestrictAddressFamilies=AF_UNIX",
            // Each connection's alone (the review of 2026-12-16, L4): no
            // other instance to signal, of /run its sockets alone, and a
            // bound on what one connection takes.
            "PrivatePIDs=yes",
            "TemporaryFileSystem=/run",
            "BindReadOnlyPaths=/run/atomos-update",
            "MemoryMax=64M",
            "TasksMax=4",
            "CapabilityBoundingSet=",
            "NoNewPrivileges=yes",
            "DevicePolicy=closed",
        ] {
            assert!(
                receiver.lines().any(|written| written == line),
                "{line}:\n{receiver}"
            );
        }
        assert!(!receiver.contains("AmbientCapabilities"), "{receiver}");
        // A machine nobody pushes to has none of it.
        let rootfs = written(false, None).expect("written");
        assert!(
            rootfs
                .read("/etc/systemd/system/atomos-update-receive.socket")
                .is_none()
        );
    }

    /// The unit `name` the updater wrote into `rootfs`, as text.
    fn unit_of(rootfs: &Rootfs, name: &str) -> String {
        String::from_utf8(
            rootfs
                .read(&format!("/etc/systemd/system/{name}"))
                .expect(name)
                .to_vec(),
        )
        .expect("text")
    }

    #[test]
    fn the_reboot_follows_a_write_alone_and_the_reporter_reads_alone() {
        let program = program();
        let rootfs = written(true, Some(&program)).expect("written");
        let unit = |name: &str| unit_of(&rootfs, name);
        let (reboot, reporter) = (
            unit("atomos-update-reboot@.service"),
            unit("atomos-update-report@.service"),
        );
        // The reboot asks what the writer ended with -- told its command
        // alone, not its conditions -- and reboots for a write alone.
        assert!(
            reboot.contains(
                "\nExecStart=+/bin/sh -c '[ \"$$MONITOR_EXIT_STATUS\" = 0 ] || exit 0; exec \
                 /usr/bin/systemctl reboot --no-block'\n"
            ),
            "{reboot}"
        );
        assert!(!reboot.contains("ExecCondition"), "{reboot}");
        // The reporter reads, as root, and writes nothing; its socket the
        // receiving account's, a few at a time.
        assert!(
            reporter.contains(
                "\nExecStart=/usr/lib/atomos/atomos-update report\nStandardInput=socket\n\
                 StandardOutput=socket\n"
            ),
            "{reporter}"
        );
        assert!(
            reporter.contains("\nTemporaryFileSystem=/run\n"),
            "{reporter}"
        );
        assert!(!reporter.contains("ReadWritePaths"), "{reporter}");
        assert!(!reporter.contains("DeviceAllow"), "{reporter}");
        let socket = unit("atomos-update-report.socket");
        assert!(
            socket.contains("\nListenStream=/run/atomos-update/report\nAccept=yes\n"),
            "{socket}"
        );
        assert!(socket.contains("\nMaxConnections=4\n"), "{socket}");
        assert!(
            rootfs.entries().contains_key(
                "etc/systemd/system/sockets.target.wants/atomos-update-report.socket"
            )
        );
        // Nothing asks for a version by itself: no timer, no fetcher.
        for gone in [
            "atomos-update.timer",
            "atomos-update.service",
            "atomos-update-fetch.socket",
            "atomos-update-fetch@.service",
            "timers.target.wants/atomos-update.timer",
        ] {
            assert!(
                rootfs
                    .read(&format!("/etc/systemd/system/{gone}"))
                    .is_none(),
                "{gone}"
            );
        }
    }

    #[test]
    fn the_slots_are_linked_by_rules_that_ask_the_program() {
        let program = program();
        let rootfs = written(true, Some(&program)).expect("written");
        // The links they are allowed by: udev asks the program of the
        // disks and the slots' partitions alone.
        let rules = String::from_utf8(
            rootfs
                .read("/etc/udev/rules.d/70-atomos-slots.rules")
                .expect("the rules")
                .to_vec(),
        )
        .expect("text");
        assert!(
            rules.contains(
                "ENV{DEVTYPE}==\"partition\", ENV{ID_PART_ENTRY_TYPE}==\"\
                 4f68bce3-e8cd-4db1-96e7-fbcaf984b709|2c7357ed-ebd2-46d9-aec1-23d437ec2bf5\", \
                 IMPORT{program}=\"/usr/lib/atomos/atomos-update slot-of %k\"\n"
            ),
            "{rules}"
        );
        assert!(
            rules
                .contains("ENV{ATOMOS_SLOT}==\"?*\", SYMLINK+=\"disk/atomos/$env{ATOMOS_SLOT}\"\n"),
            "{rules}"
        );
        assert!(rules.starts_with("# Written by atomos: updates"), "{rules}");
    }

    #[test]
    fn the_clock_s_unit_asks_chrony_again_for_every_push_and_never_fails() {
        // Outside the sandbox, after chrony, the mark left or taken away,
        // and the unit never failed: a clock not set is the writer's
        // refusal, which the administrator reads (decision 0098).
        let program = program();
        let rootfs = written(true, Some(&program)).expect("written");
        let unit = |name: &str| {
            String::from_utf8(
                rootfs
                    .read(&format!("/etc/systemd/system/{name}"))
                    .expect(name)
                    .to_vec(),
            )
            .expect("text")
        };
        let writer = unit("atomos-update-push-a@.service");
        let clock = unit("atomos-update-clock.service");
        for line in [
            "\nType=oneshot\n",
            "\nTimeoutStartSec=360s\n",
            "\nAfter=chrony.service\n",
            "\nRuntimeDirectory=atomos-update-clock\n",
            "\nRuntimeDirectoryPreserve=yes\n",
            "\nExecStart=+/bin/sh -c 'rm -f /run/atomos-update-clock/synchronised; \
             /usr/bin/chronyc -n waitsync 60 1 0 5 >/dev/null 2>&1 && \
             : >/run/atomos-update-clock/synchronised; exit 0'\n",
            "\nPrivateNetwork=yes\n",
        ] {
            assert!(clock.contains(line), "{line:?}: {clock}");
        }
        assert!(clock.ends_with(UPDATE_CONFINED), "{clock}");
        assert!(
            !clock.contains("RemainAfterExit"),
            "asked again for every push: {clock}"
        );
        assert!(
            !writer.contains("time-sync") && !writer.contains("time-wait"),
            "{writer}"
        );
    }

    #[test]
    fn the_writer_waits_for_the_clock_and_a_version_on_trial_falls_back_by_itself() {
        let program = program();
        let rootfs = written(true, Some(&program)).expect("written");
        let unit = |name: &str| {
            String::from_utf8(
                rootfs
                    .read(&format!("/etc/systemd/system/{name}"))
                    .expect(name)
                    .to_vec(),
            )
            .expect("text")
        };
        let writer = unit("atomos-update-push-a@.service");
        // Not held back by a unit failed since the version that runs was
        // marked good: the program holds it to that.
        assert!(
            !writer.contains("Requires=boot-complete.target"),
            "{writer}"
        );
        // After the minimum is read and raised, and after the clock's unit
        // asked chrony again, for this push, whether it set the clock --
        // five minutes at most, its answer shown the writer read-only: the
        // time-sync target, which would hold back every unit ordered after
        // it while no source is reached, is not pulled in. A clock not set
        // is a refusal the administrator reads (decision 0098).
        assert!(
            writer.contains(
                "\nWants=atomos-update-clock.service\nAfter=boot-complete.target \
                 systemd-bless-boot.service atomos-update-floor.service \
                 atomos-update-raise.service atomos-update-clock.service\n"
            ),
            "{writer}"
        );
        assert!(
            writer.contains("\nBindReadOnlyPaths=-/run/atomos-update-clock\n"),
            "{writer}"
        );
        let waited = clock_wait(true);
        assert!(
            waited.starts_with("+/bin/sh -c '/usr/bin/chronyc -n waitsync 30 1 0 10 ")
                && waited.contains("<5>atomos-update: the clock is not set")
                && waited.ends_with("exit 1; }'"),
            "{waited}"
        );
        // The writer alone in a PID namespace, and /dev read-only to it:
        // root, it signals no process of the machine's and replaces no
        // link of udev's; stopped at once, and a day at most. Read-only by
        // a bind of its own: the PID namespace has systemd mount /dev
        // writable over what ReadOnlyPaths=/dev asked, and /dev stayed
        // writable on every machine of stage 3 at 0ee0371e.
        assert!(
            writer.contains(
                "\nPrivatePIDs=yes\nBindReadOnlyPaths=/dev\nKillSignal=SIGKILL\n\
                 TimeoutStartSec=1d\n"
            ),
            "{writer}"
        );
        assert!(!writer.contains("\nReadOnlyPaths=/dev"), "{writer}");
        // The reporter, root's too, in a PID namespace of its own (§12b),
        // and a minute at most.
        let reporter = unit("atomos-update-report@.service");
        assert!(
            reporter.contains("\nRestrictAddressFamilies=AF_UNIX\nTemporaryFileSystem=/run\n"),
            "{reporter}"
        );
        assert!(reporter.contains("\nPrivatePIDs=yes\n"), "{reporter}");
        assert!(!reporter.contains("BindReadOnlyPaths=/dev"), "{reporter}");
        assert!(reporter.contains("\nRuntimeMaxSec=1min\n"), "{reporter}");
        // A version on trial whose boot did not complete within the trial
        // window is started again, and nothing else is.
        let (fallback, timer) = (
            unit("atomos-update-fallback.service"),
            unit("atomos-update-fallback.timer"),
        );
        assert!(fallback.ends_with(UPDATE_CONFINED), "{fallback}");
        assert!(
            fallback.contains("\nRestrictAddressFamilies=AF_UNIX\nPrivatePIDs=yes\n"),
            "{fallback}"
        );
        assert!(
            fallback.contains(
                "\nExecCondition=+/usr/lib/atomos/atomos-update trial\n\
                 ExecStart=+/usr/bin/systemctl reboot --no-block\n"
            ),
            "{fallback}"
        );
        // Every command of the reboot's and the fallback's runs outside
        // the sandbox, and so none is given a /run of its own: systemd
        // mounts it for those commands too.
        let reboot = unit("atomos-update-reboot@.service");
        for text in [&reboot, &fallback] {
            assert!(!text.contains("TemporaryFileSystem=/run"), "{text}");
            for line in text.lines().filter(|line| line.starts_with("Exec")) {
                assert!(line.contains("=+"), "{line}");
            }
        }
        // Counted from when the vault is open, the boot not held back for
        // it: no default dependencies, which order timers.target after.
        assert!(
            timer.contains(
                "\nDefaultDependencies=no\nRequires=sysinit.target\nAfter=sysinit.target \
                 atomos-keyring.service\n"
            ),
            "{timer}"
        );
        assert!(timer.contains("\nOnActiveSec=15min\n"), "{timer}");
        assert!(timer.contains("\nWantedBy=multi-user.target\n"), "{timer}");
        // A unit that would stop the machine starts it again on trial.
        let on_trial =
            String::from_utf8(rootfs.read(ON_TRIAL).expect("there").to_vec()).expect("text");
        // Where atomos-init looks for it, and for the units it is laid over.
        assert_eq!(&ON_TRIAL[1..], atomos_init::slot::ON_TRIAL);
        assert_eq!(
            atomos_config::schema::update::ON_TRIAL_NAMED,
            atomos_init::slot::ON_TRIAL_NAMED
        );
        assert_eq!(&crate::build::UNITS[1..], atomos_init::slot::UNITS);
        assert!(on_trial.ends_with("\nFailureAction=reboot\n"), "{on_trial}");
        // And emergency and rescue mode, in the same window.
        let rescued = String::from_utf8(rootfs.read(RESCUED_ON_TRIAL).expect("there").to_vec())
            .expect("text");
        assert_eq!(&RESCUED_ON_TRIAL[1..], atomos_init::slot::RESCUED_ON_TRIAL);
        assert!(rescued.ends_with("\nRuntimeMaxSec=15min\n"), "{rescued}");
        assert!(
            timer.contains("\nUnit=atomos-update-fallback.service\n"),
            "{timer}"
        );
    }

    /// What `systemd-analyze verify` says of `units`, each written by its
    /// name into a directory of the test's own -- the lines that say a
    /// setting it could not read, or a unit it would not start for one.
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
        let out = std::process::Command::new(&argv[0])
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

    #[test]
    #[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
    fn systemd_verifies_every_line_of_the_units_that_ask_the_clock() {
        // The minimum's read, its raise and the push's clock unit, whether
        // something can set the clock or not: every line read -- a quote in
        // a single-quoted `sh -c` once left the raise a unit systemd would
        // not load, and so no raise at all.
        for settable in [true, false] {
            let units: Vec<(String, String)> = crate::build::updater_units(true, settable)
                .into_iter()
                .filter(|(name, _)| [FLOOR, RAISE, CLOCK].contains(&name.as_str()))
                .collect();
            assert_eq!(units.len(), 3);
            assert_eq!(unread_settings(&units), Vec::<String>::new(), "{settable}");
        }
        // And such a quote is said: the check reads what it is to read.
        let broken: Vec<(String, String)> = crate::build::updater_units(true, false)
            .into_iter()
            .filter(|(name, _)| name == RAISE)
            .map(|(name, text)| {
                (
                    name,
                    text.replace("no clock of a hypervisor", "no hypervisor's clock"),
                )
            })
            .collect();
        assert!(
            broken[0].1.contains("hypervisor's"),
            "the raise says the words it is broken by"
        );
        let said = unread_settings(&broken);
        assert!(said.iter().any(|line| line.contains(RAISE)), "{said:?}");
    }

    #[test]
    #[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
    fn systemd_verifies_what_is_laid_over_emergency_and_rescue_mode() {
        // Laid as atomos-init lays it, over the units Debian's systemd
        // ships: every word of it read.
        let temporary = tempfile::tempdir().expect("a directory");
        let directory = temporary.path();
        let units: Vec<std::path::PathBuf> = atomos_init::slot::RESCUE_UNITS
            .iter()
            .map(|name| {
                let unit = directory.join(name);
                std::fs::copy(
                    std::path::Path::new("/usr/lib/systemd/system").join(name),
                    &unit,
                )
                .expect("Debian's unit");
                let drop_ins = directory.join(format!("{name}.d"));
                std::fs::create_dir_all(&drop_ins).expect("made");
                std::fs::write(
                    drop_ins.join(atomos_init::slot::ON_TRIAL_NAMED),
                    crate::build::rescued_on_trial(),
                )
                .expect("written");
                unit
            })
            .collect();
        let verified = |units: &[std::path::PathBuf]| {
            let argv = atomos_testkit::systemd::verify(units);
            let out = std::process::Command::new(&argv[0])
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
        // A word systemd does not know is said: the drop-in is read.
        std::fs::write(
            directory
                .join(format!("{}.d", atomos_init::slot::RESCUE_UNITS[0]))
                .join(atomos_init::slot::ON_TRIAL_NAMED),
            crate::build::rescued_on_trial().replace("SuccessAction", "SuccesAction"),
        )
        .expect("written");
        assert!(verified(&units).contains("SuccesAction"));
    }

    #[test]
    fn every_check_of_the_boot_s_assessment_starts_the_fallback_where_it_fails() {
        // Decision 0078: a module's check -- ssh, linked as
        // atomos_modules::systemd::boot_critical links it -- and the
        // minimum version's alike; a unit the target merely wants is none.
        let mut config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
        pushed_to(&mut config);
        let checked = || {
            let mut rootfs = Rootfs::new();
            for (wanted, unit) in [
                ("boot-complete.target.requires", "ssh.service"),
                ("multi-user.target.wants", "chrony.service"),
            ] {
                rootfs
                    .link(
                        &format!("/etc/systemd/system/{wanted}/{unit}"),
                        &format!("/usr/lib/systemd/system/{unit}"),
                    )
                    .expect("linked");
            }
            rootfs
        };
        let program = program();
        let mut rootfs = checked();
        updater_written(&config, &mut rootfs, Some(&program)).expect("written");
        let drop_in = |rootfs: &Rootfs, unit: &str| {
            rootfs
                .read(&format!("/etc/systemd/system/{unit}.d/{CHECK_FALLS_BACK}"))
                .map(|text| String::from_utf8(text.to_vec()).expect("text"))
        };
        for check in ["ssh.service", FLOOR] {
            let text = drop_in(&rootfs, check).unwrap_or_else(|| panic!("{check} falls back"));
            // The build's text, whose one directive starts the fallback --
            // systemd's reading of it the claim updates:checks_fall_back's.
            assert_eq!(text, crate::build::check_falls_back());
            assert!(
                text.ends_with("\nOnFailure=atomos-update-fallback.service\n"),
                "{text}"
            );
            assert_eq!(
                rootfs
                    .entries()
                    .get(&format!("etc/systemd/system/{check}.d/{CHECK_FALLS_BACK}"))
                    .map(|entry| entry.mode),
                Some(0o644)
            );
        }
        assert_eq!(drop_in(&rootfs, "chrony.service"), None, "not a check");
        assert_eq!(
            drop_in(&rootfs, RAISE),
            None,
            "after the target, no check of it"
        );
        // The fallback it starts reboots a version on trial alone: one
        // marked good keeps running, its unit failed the alert.
        let fallback = String::from_utf8(
            rootfs
                .read("/etc/systemd/system/atomos-update-fallback.service")
                .expect("the fallback")
                .to_vec(),
        )
        .expect("text");
        assert!(
            fallback.contains(
                "\nExecCondition=+/usr/lib/atomos/atomos-update trial\n\
                 ExecStart=+/usr/bin/systemctl reboot --no-block\n"
            ),
            "{fallback}"
        );
        // A machine that takes no updates has no fallback to start.
        let mut none = checked();
        config.published = None;
        updater_written(&config, &mut none, None).expect("nothing written");
        assert_eq!(drop_in(&none, "ssh.service"), None);
    }

    #[test]
    fn the_velocity_brake_s_clocks_are_read_by_a_unit_of_their_own_before_each_pass() {
        // Decision 0097: the writer reaches no TPM, and what a + command of
        // its leaves in its /run of its own is gone once it ends -- so the
        // boot and the TPM's clock are read by a oneshot the writer wants,
        // started again before each of its passes, into a directory shown
        // the writer read-only.
        let program = program();
        let rootfs = written(true, Some(&program)).expect("written");
        let unit = |name: &str| {
            String::from_utf8(
                rootfs
                    .read(&format!("/etc/systemd/system/{name}"))
                    .expect(name)
                    .to_vec(),
            )
            .expect("text")
        };
        let (clock, writer) = (
            unit(BRAKE_CLOCK),
            unit(&atomos_config::schema::update::writer("a")),
        );
        let directory = atomos_brake::clock::DIRECTORY;
        assert!(
            writer.contains(&format!("\nWants={BRAKE_CLOCK}\nAfter={BRAKE_CLOCK}\n")),
            "{writer}"
        );
        assert!(
            writer.contains(&format!("\nBindReadOnlyPaths=-{directory}\n")),
            "{writer}"
        );
        assert!(!writer.contains("tpm"), "{writer}");
        // Its first command, the boot as systemd says it: /proc/sys, where
        // the kernel says it, is hidden by ProcSubset=pid. Its second, which
        // may fail alone, the ledger's anchor: read where the TPM holds it,
        // then begun or raised as the program says the ledger asks -- the
        // commands atomos_image::floor writes, held to swtpm by its oracle.
        let commands: Vec<&str> = clock
            .lines()
            .filter_map(|line| line.strip_prefix("ExecStart="))
            .collect();
        assert_eq!(commands.len(), 2, "{clock}");
        assert_eq!(
            shell_s(commands[0]),
            atomos_brake::clock::sense_commands(directory, "%b")
        );
        let anchor = atomos_brake::clock::ANCHOR;
        let (peek, read, raise) = {
            use atomos_image::floor::{
                ANCHOR_PATIENCE, LEDGER_ANCHOR, counter_peek_commands, counter_raise_commands,
                counter_read_commands,
            };
            (
                counter_peek_commands(LEDGER_ANCHOR, anchor, ANCHOR_PATIENCE),
                counter_read_commands(LEDGER_ANCHOR, anchor, ANCHOR_PATIENCE),
                counter_raise_commands(LEDGER_ANCHOR, anchor, "echo \"$what\"", ANCHOR_PATIENCE),
            )
        };
        // Its failure ignored, and its script handed `sh` whole: the
        // raise says "the velocity brake's ledger anchor", whose quote once
        // ended the word systemd read (`sh: ledger: 3: Syntax error`).
        assert!(commands[1].starts_with("-/bin/sh -c '"), "{}", commands[1]);
        let anchored = shell_s(commands[1]);
        assert!(
            anchored.starts_with(&format!(
                "mkdir -p {anchor}; if [ ! -e /dev/tpmrm0 ]; then "
            )),
            "{anchored}"
        );
        assert!(
            anchored.ends_with(&format!(
                "exit 0; fi; {peek}; what=$({PROGRAM} brake anchor) || what=none; case \"$what\" \
                 in none) ;; begin) {read} ;; *) {read}; {raise} ;; esac"
            )),
            "{anchored}"
        );
        assert!(raise.contains("brake's ledger anchor"), "{raise}");
        // Started again by every writer: not active once it ran.
        assert!(clock.contains("\nType=oneshot\n"), "{clock}");
        assert!(!clock.contains("RemainAfterExit"), "{clock}");
        for line in [
            "RuntimeDirectory=atomos-brake",
            "RuntimeDirectoryPreserve=yes",
            "DeviceAllow=/dev/tpmrm0 rw",
            "SupplementaryGroups=tss",
            "Environment=TPM2TOOLS_TCTI=device:/dev/tpmrm0",
            "PrivateNetwork=yes",
            "PrivatePIDs=yes",
            "TimeoutStartSec=2min",
        ] {
            assert!(clock.contains(&format!("\n{line}\n")), "{line}: {clock}");
        }
        assert!(clock.ends_with(UPDATE_CONFINED), "{clock}");
        assert!(!clock.contains("ExecStart=+"), "{clock}");
    }

    /// The minimum's two units as the updater writes them: the one that
    /// reads it, and the one that raises it.
    fn floor_units() -> (String, String) {
        let program = program();
        let rootfs = written(true, Some(&program)).expect("written");
        let unit = |name: &str| {
            String::from_utf8(
                rootfs
                    .read(&format!("/etc/systemd/system/{name}"))
                    .expect(name)
                    .to_vec(),
            )
            .expect("text")
        };
        (unit(FLOOR), unit(RAISE))
    }

    /// The scripts a unit's `text` runs by `sh` with no prefix, as systemd
    /// hands them to it, their dollars as written before they were doubled.
    fn scripts(text: &str) -> Vec<String> {
        text.lines()
            .filter_map(|line| line.strip_prefix("ExecStart=/bin/sh "))
            .map(|line| shell_s(&format!("/bin/sh {line}")))
            .collect()
    }

    /// The script the `ExecStart=` `value` hands `sh -c`, as systemd reads
    /// the line, its dollars as written before they were doubled.
    fn shell_s(value: &str) -> String {
        let words = crate::build::command_words(value);
        assert!(
            words.len() == 3 && words[0] == "/bin/sh" && words[1] == "-c",
            "{value}: {words:?}"
        );
        words[2].replace("$$", "$")
    }

    #[test]
    fn the_record_of_the_last_version_proven_is_raised_before_the_minimum() {
        // Decision 0094: left by the program, written into the TPM by the
        // commands the oracle holds to a software TPM, before the counter
        // is raised -- and nothing kept in /var, which is memory.
        let (floor, raise) = floor_units();
        let directory = atomos_image::floor::DIRECTORY;
        assert_eq!(
            scripts(&raise),
            [
                atomos_image::floor::proven::record_commands(directory, 300),
                atomos_image::floor::raise_commands(
                    directory,
                    "/usr/lib/atomos/atomos-update floor raise",
                    300
                )
            ]
        );
        assert!(
            raise.contains(
                "\nExecStart=/usr/lib/atomos/atomos-update floor record\nExecStart=/bin/sh -c '"
            ),
            "{raise}"
        );
        for text in [&floor, &raise] {
            assert!(!text.contains("StateDirectory="), "{text}");
        }
        // Five minutes each for the record, the clock and the counter.
        assert!(raise.contains("\nTimeoutStartSec=1200s\n"), "{raise}");
    }

    #[test]
    fn the_minimum_version_is_read_before_boot_complete_and_raised_once_marked_good() {
        // Decision 0078: the counter read through tpm2-tools by the commands
        // atomos_image::floor writes -- the ones its oracle holds to a
        // software TPM -- word for word but for systemd's doubled dollars.
        let (floor, raise) = floor_units();
        let directory = atomos_image::floor::DIRECTORY;
        assert_eq!(
            scripts(&floor),
            [atomos_image::floor::read_commands(directory, 60)]
        );
        for text in [&floor, &raise] {
            assert!(text.ends_with(UPDATE_CONFINED), "{text}");
            assert!(
                text.contains(
                    "\nEnvironment=TPM2TOOLS_TCTI=device:/dev/tpmrm0\n\
                     RuntimeDirectory=atomos-update-floor\nRuntimeDirectoryPreserve=yes\n\
                     DeviceAllow=/dev/tpmrm0 rw\nSupplementaryGroups=tss\nPrivateNetwork=yes\n"
                ),
                "{text}"
            );
            // Root's, in a PID namespace of its own (§12b).
            assert!(
                text.contains("\nRestrictAddressFamilies=AF_UNIX\nPrivatePIDs=yes\n"),
                "{text}"
            );
            assert!(
                text.contains("\nExecStart=/usr/lib/atomos/atomos-update floor held\n"),
                "{text}"
            );
            // Not a single dollar systemd would expand.
            assert!(!text.replace("$$", "").contains('$'), "{text}");
        }
        // The read before boot-complete.target, a check it requires; the
        // raise after the version is marked good, never on trial.
        // After the TPM's device, which it waits for -- tries of a minute
        // beyond it, under a deadline -- and before boot-complete.target.
        assert!(
            floor.contains(
                "\nWants=tpm2.target dev-tpmrm0.device\nAfter=tpm2.target \
                 dev-tpmrm0.device\nBefore=boot-complete.target\n"
            ),
            "{floor}"
        );
        assert!(floor.contains("\nTimeoutStartSec=5min\n"), "{floor}");
        // Whether chrony set the clock, asked outside the sandbox between
        // the read and the program -- two minutes, every five seconds --
        // and in the raise not at all, which waits for the clock itself.
        // Each script as systemd hands it to `sh`, never as the unit spells
        // it: a quote or a backslash in one is escaped there.
        let started: Vec<&str> = floor
            .lines()
            .filter_map(|line| line.strip_prefix("ExecStart="))
            .collect();
        assert_eq!(started.len(), 3, "{floor}");
        assert_eq!(
            shell_s(started[0]),
            atomos_image::floor::read_commands(directory, 60)
        );
        assert!(started[1].starts_with("+/bin/sh -c "), "{floor}");
        assert_eq!(
            shell_s(started[1]),
            atomos_image::floor::clock_commands(directory, 120, 5)
        );
        assert_eq!(started[2], "/usr/lib/atomos/atomos-update floor held");
        assert!(!raise.contains("waitsync 24"), "{raise}");
        // Wanted by multi-user.target and after boot-complete.target: with
        // its default dependencies the target would be ordered after it, a
        // cycle with systemd-boot-check-no-failures on a counted start.
        assert!(
            raise.contains(
                "\nDefaultDependencies=no\nRequires=atomos-update-floor.service\n\
                 After=atomos-update-floor.service boot-complete.target \
                 systemd-bless-boot.service\nConflicts=shutdown.target\n\
                 Before=shutdown.target\n"
            ),
            "{raise}"
        );
        assert!(floor.contains("\nRemainAfterExit=yes\n"), "{floor}");
        assert!(
            raise.contains(
                "\nRequires=atomos-update-floor.service\nAfter=atomos-update-floor.service \
                 boot-complete.target systemd-bless-boot.service\n"
            ),
            "{raise}"
        );
        assert!(
            raise.contains(&format!(
                "\nExecCondition={}\n",
                atomos_config::schema::update::MARKED_GOOD
            )),
            "{raise}"
        );
        assert!(
            raise.contains(&format!("\nExecCondition={}\n", clock_wait(true))),
            "{raise}"
        );
    }

    #[test]
    fn the_writer_judges_by_the_minimum_after_its_units_and_never_reaches_the_tpm() {
        let program = program();
        let rootfs = written(true, Some(&program)).expect("written");
        let unit = |name: &str| {
            String::from_utf8(
                rootfs
                    .read(&format!("/etc/systemd/system/{name}"))
                    .expect(name)
                    .to_vec(),
            )
            .expect("text")
        };
        let (writer, reporter) = (
            unit("atomos-update-push-b@.service"),
            unit("atomos-update-report@.service"),
        );
        // The writer judges by what they read, after them, shown it read-only.
        assert!(
            writer.contains(
                "\nAfter=boot-complete.target systemd-bless-boot.service \
                 atomos-update-floor.service atomos-update-raise.service \
                 atomos-update-clock.service\n"
            ),
            "{writer}"
        );
        assert!(
            writer.contains("\nBindReadOnlyPaths=-/run/atomos-update-floor\n"),
            "{writer}"
        );
        // And what atomos-init recorded of the system it verified, where it
        // writes it.
        assert!(
            writer.contains("\nBindReadOnlyPaths=-/run/atomos-init\n"),
            "{writer}"
        );
        assert_eq!(
            format!("/{}", atomos_init::slot::ROOT_HASH),
            "/run/atomos-init/root-hash"
        );
        assert!(!writer.contains("tpmrm0"), "{writer}");
        // The report says the minimum the units read, after them, and what
        // atomos-init recorded: shown both read-only, and no TPM.
        assert!(
            reporter.contains("\nAfter=atomos-update-floor.service\n"),
            "{reporter}"
        );
        for shown in ["-/run/atomos-update-floor", "-/run/atomos-init"] {
            assert!(
                reporter.contains(&format!("\nBindReadOnlyPaths={shown}\n")),
                "{reporter}"
            );
        }
        assert!(!reporter.contains("tpmrm0"), "{reporter}");
        let link = |path: &str| {
            rootfs
                .entries()
                .get(&path[1..])
                .map(|entry| entry.content.clone())
        };
        for (wanted, unit) in [
            ("multi-user.target.wants", FLOOR),
            ("boot-complete.target.requires", FLOOR),
            ("multi-user.target.wants", RAISE),
        ] {
            assert_eq!(
                link(&format!("/etc/systemd/system/{wanted}/{unit}")),
                Some(atomos_modulekit::rootfs::Content::Symlink(format!(
                    "../{unit}"
                ))),
                "{wanted}/{unit}"
            );
        }
    }

    #[test]
    fn a_machine_updated_by_stick_alone_keeps_the_minimum_and_listens_for_no_push() {
        // Decision 0098: `updates.reachable_from: []` -- the minimum read
        // and raised, the fallback, and no socket, writer, clock or report.
        let program = program();
        let mut config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        pushed_to(&mut config);
        let defined = config.name.defined;
        config.updates = Some(atomos_yaml::Spanned::new(
            atomos_config::schema::update::Updates {
                reachable_from: atomos_yaml::Spanned::new(Vec::new(), defined),
            },
            defined,
        ));
        let mut rootfs = Rootfs::new();
        updater_written(&config, &mut rootfs, Some(&program)).expect("written");
        let units: Vec<&String> = rootfs
            .entries()
            .keys()
            .filter(|path| path.starts_with("etc/systemd/system/"))
            .collect();
        for unit in [FLOOR, RAISE, "atomos-update-fallback.timer"] {
            assert!(
                units.iter().any(|path| path.ends_with(&format!("/{unit}"))),
                "{unit}: {units:?}"
            );
        }
        for absent in ["push", "report", "clock", "reboot", "sockets.target.wants"] {
            assert!(
                !units.iter().any(|path| path.contains(absent)),
                "{absent}: {units:?}"
            );
        }
    }

    #[test]
    fn the_claim_reads_the_counter_the_units_keep() {
        // atomos-config cannot reach atomos-image: the claim's index and
        // epoch are its own, held here to the counter's.
        assert_eq!(
            atomos_config::schema::update::FLOOR_INDEX,
            atomos_image::floor::INDEX
        );
        assert_eq!(
            atomos_config::schema::update::PROVEN_INDEX,
            atomos_image::floor::proven::INDEX
        );
        assert_eq!(
            atomos_config::schema::update::FLOOR_EPOCH_DAY,
            atomos_image::floor::EPOCH_DAY
        );
        // And where the unit that reads the minimum leaves what it read at
        // boot, which the claims of a machine whose clock nothing can set
        // hold the TPM to.
        let directory = atomos_image::floor::DIRECTORY;
        for (claimed, kept) in [
            (
                atomos_config::schema::update::FLOOR_READ_COUNT,
                atomos_image::floor::COUNT,
            ),
            (
                atomos_config::schema::update::FLOOR_READ_RECORD,
                atomos_image::floor::proven::VALUE,
            ),
            (
                atomos_config::schema::update::FLOOR_READ_NO_RECORD,
                atomos_image::floor::proven::ABSENT,
            ),
            (
                atomos_config::schema::update::FLOOR_READ_RECORD_PUBLIC,
                atomos_image::floor::proven::PUBLIC,
            ),
            (
                atomos_config::schema::update::FLOOR_READ_COUNT_REFUSED,
                atomos_image::floor::FAILED,
            ),
            (
                atomos_config::schema::update::FLOOR_READ_RECORD_REFUSED,
                atomos_image::floor::proven::FAILED,
            ),
        ] {
            assert_eq!(claimed, format!("{directory}/{kept}"));
        }
    }

    #[test]
    fn the_hardware_is_read_where_it_is_seen_and_shown_the_writer_read_only() {
        // The writer sees none of the machine's network interfaces: a unit
        // of its own, in the machine's network namespace with no address
        // family but AF_UNIX and the whole baseline kept -- ProcSubset=pid
        // among it, as CPUID answers what /proc/cpuinfo would (the review of
        // 2026-12-17, H4) -- records them, on every machine, pushed to or
        // not, and every writer wants it and reads its record read-only.
        for pushed in [false, true] {
            let units = crate::build::updater_units(pushed, true);
            let unit = |name: &str| {
                units
                    .iter()
                    .find(|(written, _)| written == name)
                    .map(|(_, text)| text.clone())
                    .expect(name)
            };
            let hardware = unit("atomos-update-hardware.service");
            assert!(
                hardware.contains("\nAfter=atomos-update-floor.service\n"),
                "{hardware}"
            );
            // Started by every claim that asks it, one after the other.
            assert!(
                hardware.contains("\nStartLimitIntervalSec=0\n\n"),
                "{hardware}"
            );
            assert!(
                hardware.contains(
                    "\nType=oneshot\nExecStart=/usr/lib/atomos/atomos-update hardware\n\
                     RuntimeDirectory=atomos-update-hardware\nRuntimeDirectoryPreserve=yes\n\
                     IPAddressDeny=any\nRestrictAddressFamilies=AF_UNIX\nPrivatePIDs=yes\n"
                ),
                "{hardware}"
            );
            assert!(!hardware.contains("PrivateNetwork"), "{hardware}");
            assert!(hardware.ends_with(UPDATE_CONFINED), "{hardware}");
            assert!(hardware.contains("\nProcSubset=pid\n"), "{hardware}");
            if pushed {
                for slot in atomos_config::schema::update::SLOTS {
                    let writer = unit(&atomos_config::schema::update::writer(slot));
                    assert!(
                        writer.contains(
                            "\nWants=atomos-update-hardware.service\n\
                             After=atomos-update-hardware.service\n"
                        ),
                        "{writer}"
                    );
                    assert!(
                        writer.contains(&format!(
                            "\nBindReadOnlyPaths=-{}\n",
                            atomos_hardware::inventory::RECORDED
                        )),
                        "{writer}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_machine_nothing_can_set_the_clock_of_asks_chrony_once_and_waits_for_nothing() {
        // Nothing the machine reaches can set its clock -- no time server it
        // has a way to, and no hypervisor's clock: the minimum's read, the
        // raise and each push's clock unit ask chrony once, where a machine
        // whose clock something can set waits two minutes, five and five.
        // Every unit is the same otherwise: one way, its patience the
        // difference.
        let waiting = crate::build::updater_units(true, true);
        let asking = crate::build::updater_units(true, false);
        assert_eq!(waiting.len(), asking.len());
        for ((name, waits), (named, asks)) in waiting.iter().zip(&asking) {
            assert_eq!(name, named);
            let expected = match name.as_str() {
                FLOOR => waits.replace("waitsync 24 1 0 5 ", "waitsync 1 1 0 5 "),
                RAISE => waits.replace(&clock_wait(true), &clock_wait(false)),
                CLOCK => waits.replace("waitsync 60 1 0 5 ", "waitsync 1 1 0 5 "),
                _ => waits.clone(),
            };
            let asks_the_clock = [FLOOR, RAISE, CLOCK].contains(&name.as_str());
            assert_eq!(waits != asks, asks_the_clock, "{name}");
            assert_eq!(asks, &expected, "{name}");
        }
        // Each a single-quoted `sh -c`, which a quote inside would end: a
        // unit systemd cannot load, and no raise at all.
        for settable in [true, false] {
            assert_eq!(clock_wait(settable).matches('\'').count(), 2, "{settable}");
        }
        let once = clock_wait(false);
        assert!(
            once.starts_with("+/bin/sh -c '/usr/bin/chronyc -n waitsync 1 1 0 10 ")
                && once.contains(&format!(
                    "<5>atomos-update: {}, so no version is judged by its day and its minimum \
                     is not raised",
                    atomos_config::schema::update::CLOCK_NEVER_SET
                ))
                && once.ends_with("exit 1; }'"),
            "{once}"
        );
        // And so for an installation that reaches no time server: its one
        // network its own, no way out, and no clock of a hypervisor's.
        let mut config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        pushed_to(&mut config);
        assert!(!atomos_config::schema::time::settable(&config));
        let mut rootfs = Rootfs::new();
        updater_written(&config, &mut rootfs, Some(&program())).expect("written");
        let raise = String::from_utf8(
            rootfs
                .read(&format!("/etc/systemd/system/{RAISE}"))
                .expect("the raise")
                .to_vec(),
        )
        .expect("text");
        assert!(
            raise.contains(&format!("\nExecCondition={once}\n")),
            "{raise}"
        );
    }

    #[test]
    fn every_unit_the_updater_s_units_require_or_want_is_one_it_writes_or_systemd_s() {
        // A unit required that the image does not carry fails every start
        // of the unit that requires it -- as systemd-time-wait-sync did,
        // which ships in the timesyncd that chrony's package conflicts
        // with. Ordering alone (After=, Before=) needs none.
        let units = crate::build::updater_units(true, true);
        let written: Vec<&str> = units.iter().map(|(name, _)| name.as_str()).collect();
        // systemd's own: its package's targets, and the TPM's device, which
        // the kernel names and udev tags for systemd.
        let systemd_s = ["sysinit.target", "tpm2.target", "dev-tpmrm0.device"];
        for (name, text) in &units {
            for needed in text
                .lines()
                .filter_map(|line| {
                    ["Requires=", "Wants=", "BindsTo=", "Requisite=", "Upholds="]
                        .iter()
                        .find_map(|directive| line.strip_prefix(directive))
                })
                .flat_map(str::split_whitespace)
            {
                assert!(
                    written.contains(&needed) || systemd_s.contains(&needed),
                    "{name} needs {needed}, which the image may not carry"
                );
            }
        }
    }

    #[test]
    fn the_updater_is_enabled_and_written_only_where_it_is_asked_for() {
        let program = program();
        let rootfs = written(true, Some(&program)).expect("written");
        let unit = |name: &str| {
            String::from_utf8(
                rootfs
                    .read(&format!("/etc/systemd/system/{name}"))
                    .expect(name)
                    .to_vec(),
            )
            .expect("text")
        };
        // Each socket a push or a report arrives on, listened on from the
        // sockets' target.
        for socket in [
            "atomos-update-push-a.socket",
            "atomos-update-push-b.socket",
            "atomos-update-report.socket",
        ] {
            assert!(unit(socket).contains("\nAccept=yes\n"), "{socket}");
        }
        let link = |path: &str| {
            rootfs
                .entries()
                .get(&path[1..])
                .map(|entry| entry.content.clone())
        };
        assert_eq!(
            link("/etc/systemd/system/multi-user.target.wants/atomos-update-fallback.timer"),
            Some(atomos_modulekit::rootfs::Content::Symlink(
                "../atomos-update-fallback.timer".to_owned()
            ))
        );
        for socket in [
            "atomos-update-push-a.socket",
            "atomos-update-push-b.socket",
            "atomos-update-report.socket",
        ] {
            assert_eq!(
                link(&format!(
                    "/etc/systemd/system/sockets.target.wants/{socket}"
                )),
                Some(atomos_modulekit::rootfs::Content::Symlink(format!(
                    "../{socket}"
                ))),
                "{socket}"
            );
        }
        assert_eq!(written(false, None).expect("written").read(PROGRAM), None);
        let handed = written(false, Some(&program)).expect_err("handed one");
        assert!(matches!(handed, Error::Update(false)), "{handed:?}");
        assert_eq!(
            handed.to_string(),
            "the configuration takes no updates, and the build was handed an atomos-update \
             for it"
        );
        let missing = written(true, None).expect_err("none handed");
        assert_eq!(
            missing.to_string(),
            "the configuration takes the versions an administrator pushes, and the build was \
             handed no atomos-update for it"
        );
        assert!(matches!(
            written(true, Some(b"no program")),
            Err(Error::Deliver(_))
        ));
        // A directory where it goes is said.
        let mut config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        pushed_to(&mut config);
        let mut rootfs = Rootfs::new();
        rootfs
            .directory(PROGRAM, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            .expect("a directory");
        let refused = updater_written(&config, &mut rootfs, Some(&program)).expect_err("occupied");
        assert!(matches!(refused, Error::Updater(_)), "{refused:?}");
        assert!(
            refused.to_string().contains("writes its updates"),
            "{}",
            atomos_error::said(&refused)
        );
    }
}
