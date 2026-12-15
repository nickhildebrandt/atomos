// SPDX-License-Identifier: Apache-2.0

//! `atomos-update` put into the image of a machine whose project says where
//! it takes its updates from (decision 0067): the program, the units that
//! run it -- written by [`crate::build`], where every unit atomos writes
//! for root is -- and the udev rules that link the slots.

use atomos_config::schema::Config;
use atomos_config::schema::update::{
    FALLBACK_TIMER, ON_TRIAL, PROGRAM, RESCUED_ON_TRIAL, SLOT_LINKS, SLOT_RULES, TIMER,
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
    // for the vault, which the timers' target is not to.
    for (target, timer) in [("timers", TIMER), ("multi-user", FALLBACK_TIMER)] {
        rootfs
            .link(
                &format!("{UNITS}/{target}.target.wants/{timer}"),
                &format!("../{timer}"),
            )
            .map_err(tree)?;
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
        CLOCK_WAIT, ON_TRIAL, PROGRAM, Published, RESCUED_ON_TRIAL,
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
        // The writer sees no socket of systemd's in /run, the fetcher's
        // alone. The starter, whose every command runs outside the
        // sandbox, has the machine's: systemd mounts a /run of a unit's own
        // for those commands too, and systemctl and chronyc there found no
        // manager and no chrony (stage 3 at 0ee0371e).
        assert!(writer.contains("\nTemporaryFileSystem=/run\n"), "{writer}");
        assert!(!starter.contains("TemporaryFileSystem=/run"), "{starter}");
        assert!(
            writer.contains("\nBindPaths=/run/atomos-update\n"),
            "{writer}"
        );
        assert!(
            starter.contains(&format!(
                "\nExecCondition={CLOCK_WAIT}\nExecStart=+/usr/bin/systemctl start"
            )),
            "{starter}"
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
                "ExecStartPost=+/bin/sh -c 'kill -s RTMIN+5 1'",
            ]
        );
        // What runs outside the writer's sandbox reaches nothing through
        // /run, which is empty for it too: no systemctl, no chronyc.
        for line in writer.lines().filter(|line| line.contains("=+")) {
            assert!(
                !line.contains("systemctl") && !line.contains("chronyc"),
                "{line}"
            );
        }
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
            CLOCK_WAIT.starts_with("+/bin/sh -c '/usr/bin/chronyc -n waitsync 30 0 0 10 ")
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
                "\nExecCondition=+/bin/sh -c '[ \"$$(/usr/lib/systemd/systemd-bless-boot \
                 status)\" = indeterminate ]'\nExecStart=+/bin/sh -c 'kill -s RTMIN+5 1'\n"
            ),
            "{fallback}"
        );
        // Every command of the starter's and the fallback's runs outside
        // the sandbox, and so neither is given a /run of its own: systemd
        // mounts it for those commands too.
        for text in [&starter, &fallback] {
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
    fn every_unit_the_updater_s_units_require_or_want_is_one_it_writes_or_systemd_s() {
        // A unit required that the image does not carry fails every start
        // of the unit that requires it -- as systemd-time-wait-sync did,
        // which ships in the timesyncd that chrony's package conflicts
        // with. Ordering alone (After=, Before=) needs none.
        let units = crate::build::updater_units();
        let written: Vec<&str> = units.iter().map(|(name, _)| name.as_str()).collect();
        let systemd_s = ["sysinit.target"];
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
