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
//! three directories it writes into -- its command line,
//! `atomos-trial-generator NORMAL-DIR EARLY-DIR LATE-DIR`
//! ([`atomos_trial_generator::command_line`]), which answers `--help` and
//! `--version` too --, and it writes the drop-ins into the first,
//! `/run/systemd/generator`, which systemd reads with every unit's own --
//! for this boot alone, as the count is. It was `atomos-init`'s,
//! which wrote them under `/run/systemd/system` before systemd started:
//! nothing of it has to come before the real init (docs/boot/atomos-init.md).
//!
//! The boot is on trial where the one reader of its state, which PID 1 and
//! `atomos-update` ask too (`atomos_init::esp::trial`), says a start again
//! starts a version with a try left ([`Trial::Restarted`]). Not for all
//! that: atomos Setup's start, which a person chose and which gives its try
//! back (roadmap M8.32); a boot marked since it was counted -- its file
//! renamed by `systemd-bless-boot`, which a reload after it runs this again
//! to see; and a boot whose start again would start no version with a try
//! left -- every version's UKI on the ESP out of tries, systemd-boot would
//! start the newest of them, this one or none better, for ever -- which
//! stays where a unit stops it, for a person. A counted boot whose state is
//! not known -- the ESP unread, or the file counted in no version's UKI
//! under a count -- is taken to have a try left, as `atomos-init` takes it
//! for its own start again.
//!
//! It says what it did into the kernel's log, as systemd's own generators
//! do, and fails -- exit 1, which systemd says and goes on past -- only
//! where a drop-in it was to write is not written; a command line its tree
//! refuses ends it with the usage status, 2, said there at error, GNU's two
//! lines.

#![forbid(unsafe_code)]

use std::io::Write as _;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use atomos_arguments::Invocation;
use atomos_init::esp::trial::Trial;
use atomos_init::{boot, esp, slot};
use atomos_journal::Priority;
use atomos_trial_generator::command_line::{self, COMMAND_LINE};

fn main() {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    let invocation = match atomos_arguments::invoked_with(
        &COMMAND_LINE,
        &identity,
        &mut atomos_journal::Lines::new(&mut KernelLog, Priority::Error),
    ) {
        ControlFlow::Continue(invocation) => invocation,
        ControlFlow::Break(status) => std::process::exit(i32::from(status)),
    };
    std::process::exit(generated(&invocation, &Machine::this()));
}

/// The kernel's log as a journal: each entry [`say`]s its message at its
/// priority, where the generator says what it did -- a refused command line
/// too.
#[derive(Debug)]
struct KernelLog;

impl atomos_journal::Journal for KernelLog {
    fn record(&mut self, entry: &atomos_journal::entry::Entry<'_>) {
        say(entry.priority, entry.message);
    }
}

/// The generator run as `invocation` asks on `machine`: the drop-ins laid
/// into the normal directory systemd handed, what it did said, and its exit
/// status. An invocation of no directory, which the tree never gives, ends
/// with the usage status, nothing laid.
fn generated(invocation: &Invocation, machine: &Machine) -> i32 {
    let Some(normal) = invocation
        .operand::<PathBuf>(command_line::NORMAL)
        .ok()
        .and_then(|mut directories| directories.pop())
    else {
        return i32::from(COMMAND_LINE.usage);
    };
    let (priority, said, code) = told(&laid(machine, &normal));
    say(priority, &said);
    code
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
#[expect(
    clippy::print_stderr,
    reason = "a generator answers systemd, which reads its standard error where the kernel's log cannot be written, never a person (CONTRIBUTING.md §6b)"
)]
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

/// What the boot is to the generator: on trial or not, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Boot {
    /// The start is atomos Setup's, which gives its try back.
    Setup,
    /// Its state, read by the one reader PID 1 and `atomos-update` ask too
    /// ([`Trial::of`]).
    Read(Trial),
    /// Counted, and its state not known, said -- `why` -- and taken to be on
    /// trial where `try_left`: an ESP that does not read, as having a try
    /// left; a file counted in that the reader refuses, as
    /// [`Trial::counted`] says of the ESP's names.
    Unknown {
        /// Why the state is not known.
        why: String,
        /// Whether a start again starts a version with a try left.
        try_left: bool,
    },
}

impl Boot {
    /// Whether the version is on trial: a start again starts a version with
    /// a try left.
    fn on_trial(&self) -> bool {
        matches!(
            self,
            Self::Read(Trial::Restarted) | Self::Unknown { try_left: true, .. }
        )
    }
}

/// What `machine`'s boot is.
fn boot_of(machine: &Machine) -> Boot {
    let variable = machine.at(esp::EFIVARS).join(slot::LOADER_BOOT_COUNT_PATH);
    let Some(counted) = std::fs::read(variable)
        .ok()
        .and_then(|variable| slot::counted_file(&variable))
    else {
        return Boot::Read(Trial::Uncounted);
    };
    let cmdline = std::fs::read(machine.at("/proc/cmdline")).unwrap_or_default();
    if boot::asks_for_setup(&boot::text(&cmdline)) {
        return Boot::Setup;
    }
    let images = machine.at(esp::RUNNING_AT).join(esp::BOOT_IMAGES);
    let names = match names(&images) {
        Ok(names) => names,
        Err(error) => {
            return Boot::Unknown {
                why: format!(
                    "{} does not read ({}), and is taken to have a version with a try left",
                    images.display(),
                    atomos_error::said(&error)
                ),
                try_left: true,
            };
        }
    };
    match Trial::of(Some(&counted), &names) {
        Ok(state) => Boot::Read(state),
        Err(error) => Boot::Unknown {
            why: format!(
                "{}, and it is counted all the same",
                atomos_error::said(&error)
            ),
            try_left: Trial::counted(&names) == Trial::Restarted,
        },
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
    boot: Boot,
    units: Vec<String>,
}

/// [`Laid`] on `machine` into `output`, the generator's first directory.
fn laid(machine: &Machine, output: &Path) -> Result<Laid, std::io::Error> {
    let boot = boot_of(machine);
    if !boot.on_trial() {
        return Ok(Laid {
            boot,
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
    Ok(Laid { boot, units })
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
    let Laid { boot, units } = match laid {
        Ok(laid) => laid,
        Err(error) => {
            return (
                Priority::Warning,
                format!(
                    "the version may be on trial, and a unit that stops the machine where it \
                     fails may still: {}",
                    atomos_error::said(error)
                ),
                1,
            );
        }
    };
    match boot {
        Boot::Read(Trial::Restarted) => on_trial(units, ""),
        Boot::Unknown {
            why,
            try_left: true,
        } => on_trial(units, &format!(": {why}")),
        Boot::Read(Trial::Exhausted) => exhausted(""),
        Boot::Unknown {
            why,
            try_left: false,
        } => exhausted(&format!(": {why}")),
        Boot::Setup => (
            Priority::Info,
            "atomos Setup's start is no try of the version, and nothing is laid over a unit"
                .to_owned(),
            0,
        ),
        Boot::Read(Trial::Uncounted) => (
            Priority::Info,
            "the boot is not counted, and nothing is laid over a unit".to_owned(),
            0,
        ),
        Boot::Read(Trial::Good) => marked("has been marked good"),
        Boot::Read(Trial::Bad) => marked("has been marked bad"),
        Boot::Read(Trial::Renamed) => marked("its file has been renamed"),
    }
}

/// What the generator says where it laid the drop-ins over `units`, `why`
/// after it, at which priority, and how it exits.
fn on_trial(units: &[String], why: &str) -> (Priority, String, i32) {
    (
        Priority::Info,
        format!(
            "the version is on trial, so {} start the machine again rather than stop it where \
             they fail{why}",
            units.join(", ")
        ),
        0,
    )
}

/// What the generator says of a counted boot whose start again would start
/// no version with a try left, `why` after it, at which priority, and how
/// it exits.
fn exhausted(why: &str) -> (Priority, String, i32) {
    (
        Priority::Critical,
        format!(
            "the version is counted, and no version on the ESP has a try left: starting the \
             machine again would start this one again, or one no better, so it is not on trial \
             and a unit that fails stops it where it stops -- a person decides{why}"
        ),
        0,
    )
}

/// What the generator says of a boot counted and `how` since -- on trial
/// no more -- at which priority, and how it exits.
fn marked(how: &str) -> (Priority, String, i32) {
    (
        Priority::Info,
        format!(
            "the boot was counted and {how} since, so it is on trial no more, and nothing is laid \
             over a unit"
        ),
        0,
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_init::{esp, slot};
    use atomos_journal::Priority;

    use super::{Boot, Machine, Trial, boot_of, generated, laid, said, told};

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
        assert_eq!(laid.boot, Boot::Read(Trial::Restarted));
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
                Boot::Read(Trial::Uncounted),
                Priority::Info,
            ),
            (
                true,
                true,
                &["atomos_20261223T0800Z+2-1.efi"][..],
                Boot::Setup,
                Priority::Info,
            ),
            (
                true,
                false,
                &[
                    "atomos_20261223T0800Z+0-3.efi",
                    "atomos_20261222T0800Z+0-3.efi",
                ][..],
                Boot::Read(Trial::Exhausted),
                Priority::Critical,
            ),
        ] {
            let at = tempfile::tempdir().expect("a directory");
            let machine = machine(&at.path().join("root"), ukis, counted, setup);
            let output = at.path().join("generator");
            let laid = laid(&machine, &output).expect("laid");
            assert_eq!(laid.boot, why);
            assert!(laid.units.is_empty(), "{laid:?}");
            assert!(!output.exists(), "{why:?}");
            let (said, _, code) = told(&Ok(laid));
            assert_eq!((said, code), (priority, 0), "{why:?}");
        }
    }

    #[test]
    fn a_boot_marked_since_it_was_counted_lays_nothing_on_a_reload() {
        // Requirement: decision 0067 -- after `systemd-bless-boot` marked
        // the version, or an update ranked it below a new one, a
        // `systemctl daemon-reload` runs the generator again,
        // `LoaderBootCountPath` still naming the file renamed since: the
        // boot is on trial no more, as `atomos-update trial` says of it.
        // Technique: state transition, counted then marked good, marked bad
        // or renamed. Oracle: the names systemd-bless-boot and the update
        // leave.
        for (uki, state, how) in [
            (
                "atomos_20261223T0800Z.efi",
                Trial::Good,
                "has been marked good",
            ),
            (
                "atomos_20261223T0800Z+0-1.efi",
                Trial::Bad,
                "has been marked bad",
            ),
            (
                "atomos_20261223T0800Z+1.efi",
                Trial::Renamed,
                "its file has been renamed",
            ),
        ] {
            let at = tempfile::tempdir().expect("a directory");
            let machine = machine(&at.path().join("root"), &[uki], true, false);
            put(
                &machine.root,
                &format!("{}/{}", esp::EFIVARS, slot::LOADER_BOOT_COUNT_PATH),
                &variable("\\EFI\\Linux\\atomos_20261223T0800Z+2-1.efi"),
            );
            let output = at.path().join("generator");
            let laid = laid(&machine, &output).expect("laid");
            assert_eq!(laid.boot, Boot::Read(state));
            assert!(laid.units.is_empty(), "{laid:?}");
            assert!(!output.exists());
            assert_eq!(
                told(&Ok(laid)),
                (
                    Priority::Info,
                    format!(
                        "the boot was counted and {how} since, so it is on trial no more, and \
                         nothing is laid over a unit"
                    ),
                    0
                )
            );
        }
    }

    #[test]
    fn a_counted_file_that_is_no_version_s_uki_is_counted_and_on_trial_only_where_a_try_is_left() {
        // Requirement: decision 0067 -- a boot counted in a file the one
        // reader refuses is counted all the same, as systemd-boot counts
        // it: on trial where a version's UKI keeps a try, so that it falls
        // back with no person there, and not where none does, so that it
        // never starts again for ever. Technique: decision table -- a try
        // left on the ESP or none. Oracle: the reader's refusal, said beside
        // what was done.
        for (ukis, try_left, priority, units) in [
            (
                &["atomos_20261223T0800Z+2-1.efi"][..],
                true,
                Priority::Info,
                6,
            ),
            (
                &[
                    "atomos_20261223T0800Z+0-3.efi",
                    "atomos_20261222T0800Z+0-1.efi",
                ][..],
                false,
                Priority::Critical,
                0,
            ),
        ] {
            let at = tempfile::tempdir().expect("a directory");
            let machine = machine(&at.path().join("root"), ukis, true, false);
            put(
                &machine.root,
                &format!("{}/{}", esp::EFIVARS, slot::LOADER_BOOT_COUNT_PATH),
                &variable("\\loader\\entries\\other+2-1.conf"),
            );
            let output = at.path().join("generator");
            let laid = laid(&machine, &output).expect("laid");
            let why = "the boot loader counts this boot's try in \
                       /loader/entries/other+2-1.conf, which is not in /EFI/Linux where the \
                       versions' UKIs are: the boot's state as a version on trial is not known, \
                       and it is counted all the same";
            assert_eq!(
                laid.boot,
                Boot::Unknown {
                    why: why.to_owned(),
                    try_left
                }
            );
            assert_eq!(laid.units.len(), units, "{laid:?}");
            let (said_at, said, code) = told(&Ok(laid));
            assert_eq!((said_at, code), (priority, 0));
            assert!(said.ends_with(&format!(": {why}")), "{said}");
        }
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
        assert_eq!(boot_of(&machine), Boot::Read(Trial::Restarted));
    }

    #[test]
    fn an_esp_that_does_not_read_is_taken_to_have_a_try_left_and_said() {
        let at = tempfile::tempdir().expect("a directory");
        let machine = machine(&at.path().join("root"), &[], true, false);
        std::fs::remove_dir_all(at.path().join("root/efi")).expect("removed");
        let output = at.path().join("generator");
        let laid = laid(&machine, &output).expect("laid");
        let Boot::Unknown {
            why: unknown,
            try_left: true,
        } = laid.boot.clone()
        else {
            panic!("{laid:?}");
        };
        assert!(
            unknown.contains("does not read") && unknown.contains("try left"),
            "{unknown}"
        );
        let (_, said, _) = told(&Ok(laid));
        assert!(said.ends_with(&format!(": {unknown}")), "{said}");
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
        assert_eq!(boot_of(&machine), Boot::Read(Trial::Uncounted));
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

    /// Verifies: REQ-ARG-17. Technique: boundary -- an invocation of no
    /// directory, which only a hand-made invocation is. Oracle:
    /// specification (the tree's usage status; nothing laid, nothing
    /// said).
    #[test]
    fn an_invocation_of_no_directory_ends_with_the_usage_status() {
        let invocation = atomos_arguments::Invocation {
            path: vec![atomos_trial_generator::command_line::COMMAND_LINE.root],
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        assert_eq!(generated(&invocation, &Machine::this()), 2);
    }
}
