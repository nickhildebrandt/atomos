// SPDX-License-Identifier: Apache-2.0

//! `atomos-update` put into the image of a machine whose project says where
//! it takes its updates from (decision 0067): the program, the units that
//! run it -- written by [`crate::build`], where every unit atomos writes
//! for root is -- and the udev rules that link the slots.

use atomos_config::schema::Config;
use atomos_config::schema::update::{
    CHECK_FALLS_BACK, FALLBACK_TIMER, FLOOR, ON_TRIAL, PROGRAM, RAISE, RESCUED_ON_TRIAL,
    SLOT_LINKS, SLOT_RULES, TIMER,
};
use atomos_modulekit::rootfs::Rootfs;

use crate::build::{Error, UNITS};
use crate::deliver;

/// `atomos-update` written, with the units that run it (decision 0067), for
/// a machine whose project says where it takes its updates from: everyone's
/// to run, as its fetcher runs as a user of its own, and linked against the
/// image's own libraries (decision 0039). The units are written by the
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
/// Nothing for a machine that takes none; a program handed for the one and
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
    let units = crate::build::updater_units()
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
    // makes a unit's `RequiredBy=`.
    for (wanted, unit) in [
        ("timers.target.wants", TIMER),
        ("multi-user.target.wants", FALLBACK_TIMER),
        ("multi-user.target.wants", FLOOR),
        ("boot-complete.target.requires", FLOOR),
        ("multi-user.target.wants", RAISE),
    ] {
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
    //! `atomos-update`, put into the image of a machine whose project
    //! says where it takes its updates from (decision 0067).

    use atomos_config::schema::update::{
        CHECK_FALLS_BACK, CLOCK_WAIT, FLOOR, ON_TRIAL, PROGRAM, Published, RAISE, RESCUED_ON_TRIAL,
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

    fn written(published: bool, update: Option<&[u8]>) -> Result<Rootfs, Error> {
        let mut config =
            atomos_config::project::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        config.published = published.then(|| Published {
            project: "office".to_owned(),
            from: "https://images.example.net/office/".to_owned(),
            at: atomos_config::error::Location { line: 1, column: 1 },
            administrators: Vec::new(),
        });
        let mut rootfs = Rootfs::new();
        updater_written(&config, &mut rootfs, update).map(|()| rootfs)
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
        // Its units, each with the baseline, the writer without the
        // network and the fetcher without a device; the timer enabled.
        let unit = |name: &str| {
            String::from_utf8(
                rootfs
                    .read(&format!("/etc/systemd/system/{name}"))
                    .expect(name)
                    .to_vec(),
            )
            .expect("text")
        };
        let (starter, writer, fetcher) = (
            unit("atomos-update.service"),
            unit("atomos-update-write@.service"),
            unit("atomos-update-fetch@.service"),
        );
        for text in [&starter, &writer, &fetcher] {
            assert!(text.ends_with(UPDATE_CONFINED), "{text}");
        }
        for text in [&starter, &writer] {
            assert!(text.contains("\nPrivateNetwork=yes\nIPAddressDeny=any\n"));
        }
        // The starter asks for both slots' writers, and opens no device.
        assert!(starter.contains(
            "\nExecStart=+/usr/bin/systemctl start --no-block atomos-update-write@a.service \
             atomos-update-write@b.service\n"
        ));
        // The writer sees no socket of systemd's or chrony's in /run, the
        // fetcher's alone; the starter, whose commands ask systemd and
        // chrony, and the unit that reboots, keep theirs -- a `+` command
        // of a unit with an empty /run sees it empty too.
        assert!(writer.contains("\nTemporaryFileSystem=/run\n"), "{writer}");
        let reboot = unit("atomos-update-reboot@.service");
        for text in [&starter, &reboot] {
            assert!(!text.contains("TemporaryFileSystem=/run\n"), "{text}");
            assert!(text.ends_with(UPDATE_CONFINED), "{text}");
            assert!(
                text.contains("\nRestrictAddressFamilies=AF_UNIX\nPrivatePIDs=yes\n"),
                "{text}"
            );
        }
        assert!(
            writer.contains("\nBindPaths=/run/atomos-update\n"),
            "{writer}"
        );
        assert!(!starter.contains("BindPaths"), "{starter}");
        assert!(!starter.contains("DeviceAllow"), "{starter}");
        // The writer, systemd's condition first: the slot that runs is
        // refused before anything else is asked.
        let conditions: Vec<&str> = writer
            .lines()
            .filter(|line| line.starts_with("ExecCondition=") || line.starts_with("ExecStart"))
            .collect();
        assert_eq!(
            conditions,
            [
                "ExecCondition=/usr/lib/atomos/atomos-update free %i",
                "ExecCondition=/usr/lib/atomos/atomos-update newer",
                "ExecStart=/usr/lib/atomos/atomos-update write %i",
            ]
        );
        // The clock asked by the starter before either writer starts, and
        // the machine started again by the unit its success starts, which
        // asks first whether it wrote: a pass a condition skipped starts it
        // as well.
        assert!(starter.contains(&format!("\nExecCondition={CLOCK_WAIT}\n")));
        assert!(writer.contains("\nOnSuccess=atomos-update-reboot@%i.service\n"));
        assert!(reboot.contains(
            "\nExecCondition=+/bin/sh -c 'case %i in a|b) ;; *) exit 1;; esac; [ \
             \"$$(/usr/bin/systemctl show -P Result atomos-update-write@%i.service)\" = success \
             ]'\n\
             ExecStart=+/usr/bin/systemctl reboot --no-block\n"
        ));
        // Nothing of the writer's runs outside its sandbox: its /run is
        // empty for such a command too, so systemctl and chronyc there would
        // find no manager and no chrony (stage 3 at 0ee0371e).
        assert!(!writer.contains("=+"), "{writer}");
        // No device of its own: each instance's drop-in allows its own
        // slot's two partitions, and neither the other's nor the disk.
        assert!(!writer.contains("DeviceAllow"), "{writer}");
        assert!(writer.contains("\nDevicePolicy=closed\n"));
        for (slot, other) in [("a", "b"), ("b", "a")] {
            let devices = unit(&format!(
                "atomos-update-write@{slot}.service.d/50-slot.conf"
            ));
            let allowed: Vec<&str> = devices
                .lines()
                .filter_map(|line| line.strip_prefix("DeviceAllow="))
                .collect();
            assert_eq!(
                allowed,
                [
                    format!("/dev/disk/atomos/{slot} rw"),
                    format!("/dev/disk/atomos/{slot}-verity rw"),
                ],
                "{devices}"
            );
            assert!(!devices.contains(&format!("atomos/{other}")), "{devices}");
            assert!(
                devices
                    .lines()
                    .any(|line| line.trim_matches(['[', ']']) == "Service"),
                "{devices}"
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
        let (starter, writer, fetcher) = (
            unit("atomos-update.service"),
            unit("atomos-update-write@.service"),
            unit("atomos-update-fetch@.service"),
        );
        for text in [&starter, &writer] {
            // Not held back by a unit failed since the version that runs
            // was marked good: the program holds it to that.
            assert!(!text.contains("Requires=boot-complete.target"), "{text}");
            assert!(text.contains("\nAfter=boot-complete.target systemd-bless-boot.service"));
            // No unit of the clock's: the starter asks chrony, a while at
            // most, and the time-sync target -- which would hold back every
            // unit ordered after it while no source is reached -- is not
            // pulled in.
            assert!(
                !text.contains("time-sync") && !text.contains("time-wait"),
                "{text}"
            );
        }
        assert!(
            CLOCK_WAIT.starts_with("+/bin/sh -c '/usr/bin/chronyc -n waitsync 30 1 0 10 ")
                && CLOCK_WAIT.contains("<5>atomos-update: the clock is not set")
                && CLOCK_WAIT.ends_with("exit 1; }'"),
            "{CLOCK_WAIT}"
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
        for text in [&starter, &writer, &fetcher] {
            assert!(!text.contains("\nReadOnlyPaths=/dev"), "{text}");
        }
        // The starter and the fallback, root's too, each in a PID namespace
        // of its own (§12b), though every command of theirs runs outside it.
        assert!(
            starter.contains("\nRestrictAddressFamilies=AF_UNIX\nPrivatePIDs=yes\n"),
            "{starter}"
        );
        assert!(!starter.contains("BindReadOnlyPaths=/dev"), "{starter}");
        assert!(fetcher.contains("\nRuntimeMaxSec=1d\n"), "{fetcher}");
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
        // Every command of the starter's, the reboot's and the fallback's
        // runs outside the sandbox, and so none is given a /run of its own:
        // systemd mounts it for those commands too.
        let reboot = unit("atomos-update-reboot@.service");
        for text in [&starter, &reboot, &fallback] {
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
            let out = std::process::Command::new("systemd-analyze")
                .args(["verify", "--man=no"])
                .args(units)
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
        let mut config = atomos_config::project::alone("gw.atomos.yaml", "gw", "").expect("parses");
        config.published = Some(Published {
            project: "office".to_owned(),
            from: "https://images.example.net/office/".to_owned(),
            at: atomos_config::error::Location { line: 1, column: 1 },
            administrators: Vec::new(),
        });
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

    /// The scripts a unit's `text` runs by `sh`, as written before systemd
    /// doubled their dollars.
    fn scripts(text: &str) -> Vec<String> {
        text.lines()
            .filter_map(|line| line.strip_prefix("ExecStart=/bin/sh -c '"))
            .map(|line| line.trim_end_matches('\'').replace("$$", "$"))
            .collect()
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
        let clock = format!(
            "\nExecStart=/bin/sh -c '{}'\nExecStart=+/bin/sh -c '{}'\nExecStart=\
             /usr/lib/atomos/atomos-update floor held\n",
            atomos_image::floor::read_commands(directory, 60).replace('$', "$$"),
            atomos_image::floor::clock_commands(directory, 120, 5)
        );
        assert!(floor.contains(&clock), "{floor}");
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
            raise.contains(&format!("\nExecCondition={CLOCK_WAIT}\n")),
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
        let (writer, starter) = (
            unit("atomos-update-write@.service"),
            unit("atomos-update.service"),
        );
        // The writer judges by what they read, after them, shown it read-only.
        assert!(
            writer.contains(
                "\nAfter=boot-complete.target systemd-bless-boot.service \
                 atomos-update-floor.service atomos-update-raise.service \
                 atomos-update-fetch.socket\n"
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
        assert!(
            starter.contains("\nAfter=boot-complete.target systemd-bless-boot.service atomos-update-raise.service\n"),
            "{starter}"
        );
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
    }

    #[test]
    fn every_unit_the_updater_s_units_require_or_want_is_one_it_writes_or_systemd_s() {
        // A unit required that the image does not carry fails every start
        // of the unit that requires it -- as systemd-time-wait-sync did,
        // which ships in the timesyncd that chrony's package conflicts
        // with. Ordering alone (After=, Before=) needs none.
        let units = crate::build::updater_units();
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
        assert!(
            unit("atomos-update-fetch@.service")
                .contains("\nDynamicUser=yes\nPrivateDevices=yes\n")
        );
        assert!(
            unit("atomos-update-fetch.socket")
                .contains("\nListenStream=/run/atomos-update/fetch\nAccept=yes\n")
        );
        assert!(unit("atomos-update.timer").contains("\nUnit=atomos-update.service\n"));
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
        assert_eq!(
            link("/etc/systemd/system/timers.target.wants/atomos-update.timer"),
            Some(atomos_modulekit::rootfs::Content::Symlink(
                "../atomos-update.timer".to_owned()
            ))
        );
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
            "the configuration takes its updates from an address, and the build was handed \
             no atomos-update for it"
        );
        assert!(matches!(
            written(true, Some(b"no program")),
            Err(Error::Deliver(_))
        ));
        // A directory where it goes is said.
        let mut config =
            atomos_config::project::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        config.published = Some(Published {
            project: "office".to_owned(),
            from: "https://a.example/".to_owned(),
            at: atomos_config::error::Location { line: 1, column: 1 },
            administrators: Vec::new(),
        });
        let mut rootfs = Rootfs::new();
        rootfs
            .directory(PROGRAM, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            .expect("a directory");
        let refused = updater_written(&config, &mut rootfs, Some(&program)).expect_err("occupied");
        assert!(matches!(refused, Error::Updater(_)), "{refused:?}");
        assert!(
            refused.to_string().contains("writes its updates"),
            "{}",
            atomos_journal::said(&refused)
        );
    }
}
