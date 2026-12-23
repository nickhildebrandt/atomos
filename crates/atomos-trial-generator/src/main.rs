// SPDX-License-Identifier: Apache-2.0

//! `atomos-trial-generator`: on a boot systemd-boot counts -- a version an
//! update wrote, on trial (decision 0067) -- each unit that stops the
//! machine when it fails by what atomos wrote, its own or a package's under
//! atomos's drop-in, as decision 0065's PCR barrier, is given the image's
//! `/usr/lib/atomos/on-trial.conf` as a drop-in, so that it starts the
//! machine again instead: a try counted off each time, until systemd-boot
//! starts the version before, no person needed. Emergency and rescue mode
//! are given `/usr/lib/atomos/rescued-on-trial.conf`, so that their shell
//! does not wait for a person either.
//!
//! A systemd generator (`systemd.generator(7)`), as
//! `systemd-bless-boot-generator` is for the same count: systemd runs it
//! before it loads a unit, at every start and every reload, handing it the
//! three directories it writes into, and it writes the drop-ins into the
//! first, `/run/systemd/generator`, which systemd reads with every unit's
//! own -- for this boot alone, as the count is. It was `atomos-init`'s,
//! which wrote them under `/run/systemd/system` before systemd started:
//! nothing of it has to come before the real init (docs/boot/atomos-init.md).
//!
//! The boot is counted where systemd-boot says the file it counts the try
//! in (`LoaderBootCountPath`). Not on trial for all that: atomos Setup's
//! start, which a person chose and which gives its try back (roadmap
//! M8.32); a boot marked good since it was counted -- its file renamed by
//! `systemd-bless-boot`, which a reload after it runs this again to see;
//! and a boot whose start again would start no version with a try
//! left -- every version's UKI on the ESP out of tries, systemd-boot would
//! start the newest of them, this one or none better, for ever -- which
//! stays where a unit stops it, for a person. An ESP that does not read is
//! taken to have one, as `atomos-init` takes it for its own start again.
//!
//! It says what it did into the kernel's log, as systemd's own generators
//! do, and fails -- exit 1, which systemd says and goes on past -- only
//! where a drop-in it was to write is not written.

#![forbid(unsafe_code)]

use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_init::{boot, esp, slot};
use atomos_journal::Priority;

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if atomos_version::asked(&arguments) {
        println!("{}", atomos_version::Identity::of(env!("CARGO_BIN_NAME")));
        return;
    }
    // systemd hands a generator its three directories: the one of a unit's
    // own priority, the early one and the late one.
    let [normal, _, _] = arguments.as_slice() else {
        say(
            Priority::Error,
            &format!(
                "it is systemd's generator, handed three directories, and was given \
                 {arguments:?}: nothing laid over any unit"
            ),
        );
        std::process::exit(1);
    };
    let (priority, said, code) = told(&laid(&Machine::this(), Path::new(normal)));
    say(priority, &said);
    std::process::exit(code);
}

/// The kernel's log, where systemd's own generators say what they did.
const KERNEL_LOG: &str = "/dev/kmsg";

/// `message` written into the kernel's log at `priority`, where the
/// journal reads it as the generator's: on its standard error where the
/// kernel's log cannot be written to.
fn say(priority: Priority, message: &str) {
    said(Path::new(KERNEL_LOG), priority, message);
}

/// [`say`] into the log at `log`: whether it went there, and not onto the
/// standard error.
fn said(log: &Path, priority: Priority, message: &str) -> bool {
    let line = format!("{priority}{}: {message}\n", env!("CARGO_BIN_NAME"));
    let logged = std::fs::OpenOptions::new()
        .write(true)
        .open(log)
        // One write is one record.
        .and_then(|mut log| log.write_all(line.as_bytes()))
        .is_ok();
    if !logged {
        eprint!("{line}");
    }
    logged
}

/// Where the generator reads what it decides by, under one root: `/` on a
/// machine.
#[derive(Debug, Clone)]
struct Machine {
    root: PathBuf,
}

impl Machine {
    /// The machine this runs on.
    fn this() -> Self {
        Self {
            root: PathBuf::from("/"),
        }
    }

    /// `path`, absolute or not, under the root.
    fn at(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }
}

/// Whether the boot is on trial, and if not, why not.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Trial {
    /// The start is atomos Setup's, which gives its try back.
    Setup,
    /// What the count and the ESP's names say of it, as PID 1 and
    /// `atomos-update trial` take it too ([`esp::trial`]).
    Of(esp::Trial),
    /// Counted, and the ESP's names unread, said: taken to have a try left.
    Unread(String),
}

/// What `machine`'s boot is.
fn trial(machine: &Machine) -> Trial {
    let variable = machine.at(esp::EFIVARS).join(slot::LOADER_BOOT_COUNT_PATH);
    let Some(counted) = std::fs::read(variable)
        .ok()
        .and_then(|variable| slot::counted_file(&variable))
    else {
        return Trial::Of(esp::trial(None, &[]));
    };
    let cmdline = std::fs::read(machine.at("/proc/cmdline")).unwrap_or_default();
    if boot::asks_for_setup(&boot::text(&cmdline)) {
        return Trial::Setup;
    }
    let images = machine.at(esp::RUNNING_AT).join(esp::BOOT_IMAGES);
    match names(&images) {
        Ok(names) => Trial::Of(esp::trial(Some(&counted.name), &names)),
        Err(why) => Trial::Unread(format!(
            "{} does not read ({}), and is taken to have a version with a try left",
            images.display(),
            atomos_error::said(&why)
        )),
    }
}

/// The names in the directory `at`.
fn names(at: &Path) -> Result<Vec<String>, std::io::Error> {
    std::fs::read_dir(at)?
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect()
}

/// What was laid over which units on `machine`, into `output`: on a boot on
/// trial, each unit atomos wrote that stops the machine when it fails, and
/// emergency and rescue mode.
#[derive(Debug)]
struct Laid {
    trial: Trial,
    units: Vec<String>,
}

/// [`Laid`] on `machine` into `output`, the generator's first directory.
fn laid(machine: &Machine, output: &Path) -> Result<Laid, std::io::Error> {
    let trial = trial(machine);
    if !matches!(trial, Trial::Of(esp::Trial::TryLeft) | Trial::Unread(_)) {
        return Ok(Laid {
            trial,
            units: Vec::new(),
        });
    }
    let read = |path: &str| {
        let path = machine.at(path);
        std::fs::read(&path).map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("reading {}: {}", path.display(), atomos_error::said(&error)),
            )
        })
    };
    // Both read before anything is laid: an image that carries one carries
    // the other, and one without either lays nothing.
    let drop_in = read(slot::ON_TRIAL)?;
    let rescued = read(slot::RESCUED_ON_TRIAL)?;
    let stopping = stopping(machine)?;
    let laid_over = |name: &str, text: &[u8]| {
        let directory = output.join(format!("{name}.d"));
        std::fs::create_dir_all(&directory)?;
        std::fs::write(directory.join(slot::ON_TRIAL_NAMED), text)
    };
    let mut units = Vec::new();
    for name in stopping {
        laid_over(&name, &drop_in)?;
        units.push(name);
    }
    for name in slot::RESCUE_UNITS {
        laid_over(name, &rescued)?;
        units.push(name.to_owned());
    }
    units.sort();
    Ok(Laid { trial, units })
}

/// Where a package's units are, under the root.
const PACKAGED: &str = "usr/lib/systemd/system";

/// The services on `machine` that stop it where they fail, of those atomos
/// writes: each unit file of its own, and each unit of a package's it lays
/// a drop-in over -- `systemd-pcrphase-sysinit.service`'s halt, decision
/// 0065's barrier, is one -- each read as systemd reads it: the unit's file,
/// then atomos's drop-ins for it by their names, the last `FailureAction=`
/// the one that holds. A link is passed over: one of atomos's is a unit
/// enabled or masked, never one written.
fn stopping(machine: &Machine) -> Result<Vec<String>, std::io::Error> {
    let units = machine.at(slot::UNITS);
    let mut names = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir(&units)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let kind = entry.file_type()?;
        if kind.is_file() && name.ends_with(".service") {
            names.insert(name);
        } else if let Some(unit) = name.strip_suffix(".d")
            && kind.is_dir()
            && unit.ends_with(".service")
        {
            names.insert(unit.to_owned());
        }
    }
    let mut stopping = Vec::new();
    for name in names {
        let own = units.join(&name);
        let metadata = match std::fs::symlink_metadata(&own) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            read => Some(read?),
        };
        let mut text = match metadata {
            Some(metadata) if metadata.is_file() => std::fs::read_to_string(&own)?,
            // Masked, or enabled by a link: not one atomos wrote.
            Some(_) => continue,
            None => match std::fs::read_to_string(machine.at(PACKAGED).join(&name)) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
                read => read?,
            },
        };
        let mut drop_ins = Vec::new();
        match std::fs::read_dir(units.join(format!("{name}.d"))) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            read => {
                for entry in read? {
                    let entry = entry?;
                    if entry.file_type()?.is_file()
                        && entry.file_name().to_string_lossy().ends_with(".conf")
                    {
                        drop_ins.push(entry.path());
                    }
                }
            }
        }
        drop_ins.sort();
        for drop_in in drop_ins {
            text.push('\n');
            text.push_str(&std::fs::read_to_string(drop_in)?);
        }
        if slot::stops_the_machine(&text) {
            stopping.push(name);
        }
    }
    Ok(stopping)
}

/// What the generator says of what was `laid`, at which priority, and how
/// it exits.
fn told(laid: &Result<Laid, std::io::Error>) -> (Priority, String, i32) {
    match laid {
        Ok(Laid {
            trial: trial @ (Trial::Of(esp::Trial::TryLeft) | Trial::Unread(_)),
            units,
        }) => (
            Priority::Info,
            format!(
                "the version is on trial, so {} start the machine again rather than stop it \
                 where they fail{}",
                units.join(", "),
                match trial {
                    Trial::Unread(unread) => format!(": {unread}"),
                    _ => String::new(),
                }
            ),
            0,
        ),
        Ok(Laid {
            trial: Trial::Of(esp::Trial::Exhausted),
            ..
        }) => (
            Priority::Critical,
            "the version is counted, and no version on the ESP has a try left: starting the \
             machine again would start this one again, or one no better, so it is not on trial \
             and a unit that fails stops it where it stops -- a person decides"
                .to_owned(),
            0,
        ),
        Ok(Laid {
            trial: Trial::Setup,
            ..
        }) => (
            Priority::Info,
            "atomos Setup's start is no try of the version, and nothing is laid over a unit"
                .to_owned(),
            0,
        ),
        Ok(Laid {
            trial: Trial::Of(esp::Trial::Uncounted),
            ..
        }) => (
            Priority::Info,
            "the boot is not counted, and nothing is laid over a unit".to_owned(),
            0,
        ),
        Ok(Laid {
            trial: Trial::Of(esp::Trial::Marked),
            ..
        }) => (
            Priority::Info,
            "the boot was counted and has been marked since, so it is on trial no more, and \
             nothing is laid over a unit"
                .to_owned(),
            0,
        ),
        Err(why) => (
            Priority::Warning,
            format!(
                "the version may be on trial, and a unit that stops the machine where it fails \
                 may still: {}",
                atomos_error::said(why)
            ),
            1,
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_init::{esp, slot};
    use atomos_journal::Priority;

    use super::{Machine, Trial, laid, said, told, trial};

    /// `text` as efivarfs gives a variable holding it.
    fn variable(text: &str) -> Vec<u8> {
        let mut out = vec![6, 0, 0, 0];
        for unit in text.encode_utf16().chain([0]) {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    /// `path` under `root` written with `bytes`, its directories made.
    fn put(root: &Path, path: &str, bytes: &[u8]) {
        let path = root.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
        std::fs::write(path, bytes).expect("written");
    }

    /// A machine under `root` as an image that takes updates is: atomos's
    /// units, two of which stop the machine where they fail, the drop-ins
    /// it carries, and the ESP's UKIs `ukis`; `counted` where systemd-boot
    /// counts the start, `setup` where it is atomos Setup's.
    fn machine(root: &Path, ukis: &[&str], counted: bool, setup: bool) -> Machine {
        for (name, text) in [
            (
                "atomos-keyring.service",
                "Description=x\nFailureAction=halt\n",
            ),
            ("atomos-early-key.service", "FailureAction=poweroff-force\n"),
            ("ssh.service", "Description=x\n"),
            ("halting.timer", "FailureAction=halt\n"),
        ] {
            put(root, &format!("{}/{name}", slot::UNITS), text.as_bytes());
        }
        std::os::unix::fs::symlink(
            "atomos-keyring.service",
            root.join(slot::UNITS).join("linked.service"),
        )
        .expect("linked");
        std::fs::create_dir(root.join(slot::UNITS).join("x.service")).expect("made");
        // A package's units atomos lays drop-ins over: one it makes halt, as
        // decision 0065's barrier, and one whose halt a later drop-in takes
        // back; and a unit of atomos's own whose drop-in makes it halt.
        put(
            root,
            &format!("{}/systemd-pcrphase-sysinit.service", super::PACKAGED),
            b"[Unit]\nDescription=x\n",
        );
        for (name, text) in [
            (
                "systemd-pcrphase-sysinit.service.d/10-atomos.conf",
                "[Unit]\nFailureAction=halt\n",
            ),
            (
                "taken-back.service.d/10-atomos.conf",
                "FailureAction=halt\n",
            ),
            (
                "taken-back.service.d/20-atomos.conf",
                "FailureAction=none\n",
            ),
            ("ssh.service.d/10-atomos.conf", "FailureAction=halt\n"),
            ("ssh.service.d/notes.txt", "FailureAction=none\n"),
            ("linked.service.d/10-atomos.conf", "FailureAction=none\n"),
        ] {
            put(root, &format!("{}/{name}", slot::UNITS), text.as_bytes());
        }
        put(root, slot::ON_TRIAL, b"[Unit]\nFailureAction=reboot\n");
        put(
            root,
            slot::RESCUED_ON_TRIAL,
            b"[Service]\nRuntimeMaxSec=15min\n",
        );
        let images = format!("{}/{}", esp::RUNNING_AT, esp::BOOT_IMAGES);
        std::fs::create_dir_all(root.join(images.trim_start_matches('/'))).expect("made");
        for uki in ukis {
            put(root, &format!("{images}/{uki}"), b"");
        }
        // Counted in the first of them, as systemd-boot counts the newest.
        if counted {
            put(
                root,
                &format!("{}/{}", esp::EFIVARS, slot::LOADER_BOOT_COUNT_PATH),
                &variable(&format!(
                    "\\EFI\\Linux\\{}",
                    ukis.first()
                        .copied()
                        .unwrap_or("atomos_20261223T0800Z+2-1.efi")
                )),
            );
        }
        let cmdline: &[u8] = if setup {
            b"root=x systemd.unit=atomos-setup.target\n"
        } else {
            b"root=x\n"
        };
        put(root, "/proc/cmdline", cmdline);
        Machine {
            root: root.to_owned(),
        }
    }

    /// The drop-in laid over `unit` in `output`, where one is.
    fn drop_in(output: &Path, unit: &str) -> Option<String> {
        std::fs::read_to_string(output.join(format!("{unit}.d")).join(slot::ON_TRIAL_NAMED)).ok()
    }

    #[test]
    fn on_a_counted_boot_each_unit_that_stops_the_machine_is_given_the_drop_in_and_no_other() {
        let at = tempfile::tempdir().expect("a directory");
        let machine = machine(
            &at.path().join("root"),
            &["atomos_20261223T0800Z+2-1.efi"],
            true,
            false,
        );
        let output = at.path().join("generator");
        let laid = laid(&machine, &output).expect("laid");
        assert_eq!(laid.trial, Trial::Of(esp::Trial::TryLeft));
        assert_eq!(
            laid.units,
            [
                "atomos-early-key.service",
                "atomos-keyring.service",
                "emergency.service",
                "rescue.service",
                "ssh.service",
                "systemd-pcrphase-sysinit.service"
            ]
        );
        assert_eq!(
            drop_in(&output, "systemd-pcrphase-sysinit.service").as_deref(),
            Some("[Unit]\nFailureAction=reboot\n")
        );
        assert_eq!(
            drop_in(&output, "atomos-keyring.service").as_deref(),
            Some("[Unit]\nFailureAction=reboot\n")
        );
        for unit in slot::RESCUE_UNITS {
            assert_eq!(
                drop_in(&output, unit).as_deref(),
                Some("[Service]\nRuntimeMaxSec=15min\n")
            );
        }
        // Neither a unit whose halt a later drop-in took back, nor a link,
        // nor a timer.
        for unit in ["taken-back.service", "linked.service", "halting.timer"] {
            assert_eq!(drop_in(&output, unit), None, "{unit}");
        }
        assert_eq!(
            told(&Ok(laid)),
            (
                Priority::Info,
                "the version is on trial, so atomos-early-key.service, atomos-keyring.service, \
                 emergency.service, rescue.service, ssh.service, \
                 systemd-pcrphase-sysinit.service start the machine again rather than stop it \
                 where they fail"
                    .to_owned(),
                0
            )
        );
    }

    #[test]
    fn what_it_says_goes_into_the_kernel_s_log_or_else_onto_its_standard_error() {
        // Requirement: a generator says what it did where systemd's own say
        // it, the kernel's log, as one record. Technique: equivalence
        // partitioning -- a log that takes the line, and none. Oracle: the
        // log's bytes.
        let at = tempfile::tempdir().expect("a directory");
        let log = at.path().join("kmsg");
        std::fs::write(&log, "").expect("written");
        assert!(said(&log, Priority::Info, "laid"));
        assert_eq!(
            std::fs::read_to_string(&log).expect("read"),
            format!("{}atomos-trial-generator: laid\n", Priority::Info)
        );
        assert!(!said(&at.path().join("none/kmsg"), Priority::Info, "laid"));
    }

    #[test]
    fn a_boot_not_on_trial_lays_nothing_and_says_why() {
        // The state transitions: uncounted, counted as Setup, counted with
        // no try left -- each lays nothing.
        for (counted, setup, ukis, why, priority) in [
            (
                false,
                false,
                &["atomos_20261223T0800Z+2-1.efi"][..],
                Trial::Of(esp::Trial::Uncounted),
                Priority::Info,
            ),
            (
                true,
                true,
                &["atomos_20261223T0800Z+2-1.efi"][..],
                Trial::Setup,
                Priority::Info,
            ),
            (
                true,
                false,
                &[
                    "atomos_20261223T0800Z+0-3.efi",
                    "atomos_20261222T0800Z+0-3.efi",
                ][..],
                Trial::Of(esp::Trial::Exhausted),
                Priority::Critical,
            ),
        ] {
            let at = tempfile::tempdir().expect("a directory");
            let machine = machine(&at.path().join("root"), ukis, counted, setup);
            let output = at.path().join("generator");
            let laid = laid(&machine, &output).expect("laid");
            assert_eq!(laid.trial, why);
            assert!(laid.units.is_empty(), "{laid:?}");
            assert!(!output.exists(), "{why:?}");
            let (said, _, code) = told(&Ok(laid));
            assert_eq!((said, code), (priority, 0), "{why:?}");
        }
    }

    #[test]
    fn a_boot_marked_since_it_was_counted_lays_nothing_on_a_reload() {
        // Requirement: decision 0067 -- after `systemd-bless-boot` marked
        // the version good, a `systemctl daemon-reload` runs the generator
        // again, `LoaderBootCountPath` still naming the file renamed since:
        // the boot is on trial no more, as `atomos-update trial` says of it.
        // Technique: state transition, counted then marked. Oracle: the
        // names systemd-bless-boot leaves.
        let at = tempfile::tempdir().expect("a directory");
        let machine = machine(
            &at.path().join("root"),
            &["atomos_20261223T0800Z.efi"],
            true,
            false,
        );
        put(
            &machine.root,
            &format!("{}/{}", esp::EFIVARS, slot::LOADER_BOOT_COUNT_PATH),
            &variable("\\EFI\\Linux\\atomos_20261223T0800Z+2-1.efi"),
        );
        let output = at.path().join("generator");
        let laid = laid(&machine, &output).expect("laid");
        assert_eq!(laid.trial, Trial::Of(esp::Trial::Marked));
        assert!(laid.units.is_empty(), "{laid:?}");
        assert!(!output.exists());
        assert_eq!(
            told(&Ok(laid)),
            (
                Priority::Info,
                "the boot was counted and has been marked since, so it is on trial no more, and \
                 nothing is laid over a unit"
                    .to_owned(),
                0
            )
        );
    }

    #[test]
    fn a_version_marked_good_or_an_older_one_with_tries_is_a_try_left() {
        // The version before, marked good, counts none: a start again
        // starts it.
        let at = tempfile::tempdir().expect("a directory");
        let machine = machine(
            &at.path().join("root"),
            &["atomos_20261223T0800Z+0-3.efi", "atomos_20261222T0800Z.efi"],
            true,
            false,
        );
        assert_eq!(trial(&machine), Trial::Of(esp::Trial::TryLeft));
    }

    #[test]
    fn an_esp_that_does_not_read_is_taken_to_have_a_try_left_and_said() {
        let at = tempfile::tempdir().expect("a directory");
        let machine = machine(&at.path().join("root"), &[], true, false);
        std::fs::remove_dir_all(at.path().join("root/efi")).expect("removed");
        let output = at.path().join("generator");
        let laid = laid(&machine, &output).expect("laid");
        let Trial::Unread(unread) = laid.trial.clone() else {
            panic!("{laid:?}");
        };
        assert!(
            unread.contains("does not read") && unread.contains("try left"),
            "{unread}"
        );
        let (_, said, _) = told(&Ok(laid));
        assert!(said.ends_with(&format!(": {unread}")), "{said}");
    }

    #[test]
    fn a_variable_that_names_no_file_is_no_count() {
        let at = tempfile::tempdir().expect("a directory");
        let machine = machine(&at.path().join("root"), &[], false, false);
        put(
            &machine.root,
            &format!("{}/{}", esp::EFIVARS, slot::LOADER_BOOT_COUNT_PATH),
            &variable("\\EFI\\Linux\\"),
        );
        assert_eq!(trial(&machine), Trial::Of(esp::Trial::Uncounted));
    }

    #[test]
    fn an_image_without_what_it_lays_over_lays_nothing_and_fails_naming_the_file() {
        let at = tempfile::tempdir().expect("a directory");
        let root = at.path().join("root");
        let machine = machine(&root, &["atomos_20261223T0800Z+2-1.efi"], true, false);
        std::fs::remove_file(root.join(slot::RESCUED_ON_TRIAL)).expect("removed");
        let output = at.path().join("generator");
        let missing = laid(&machine, &output).expect_err("no drop-in for rescue mode");
        assert!(
            missing.to_string().starts_with(&format!(
                "reading {}: ",
                root.join(slot::RESCUED_ON_TRIAL).display()
            )),
            "{}",
            atomos_error::said(&missing)
        );
        assert!(!output.exists());
        let (priority, said, code) = told(&Err(missing));
        assert_eq!((priority, code), (Priority::Warning, 1));
        assert!(said.starts_with("the version may be on trial"), "{said}");
        // No directory of units: said too.
        put(&root, slot::RESCUED_ON_TRIAL, b"x");
        std::fs::remove_dir_all(root.join(slot::UNITS)).expect("removed");
        assert!(laid(&machine, &output).is_err());
    }

    #[test]
    fn a_drop_in_that_cannot_be_written_fails_the_generator() {
        let at = tempfile::tempdir().expect("a directory");
        let machine = machine(
            &at.path().join("root"),
            &["atomos_20261223T0800Z+2-1.efi"],
            true,
            false,
        );
        // A file where the output's directory is to be.
        let output = at.path().join("generator");
        std::fs::write(&output, b"").expect("written");
        assert!(laid(&machine, &output).is_err());
    }

    #[test]
    fn the_machine_is_the_root_and_its_paths_are_under_it() {
        let machine = Machine::this();
        assert_eq!(machine.at(esp::EFIVARS), Path::new(esp::EFIVARS));
        assert_eq!(machine.at(slot::UNITS), Path::new("/").join(slot::UNITS));
    }
}
