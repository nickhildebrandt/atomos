// SPDX-License-Identifier: Apache-2.0

//! What the unit a process runs in held at most: its control group's
//! `memory.peak` (cgroup v2, the kernel's `Documentation/admin-guide/
//! cgroup-v2.rst`), read by the process itself as it ends, and the line it
//! says it in (measurement 0240, amended 2026-12-26).
//!
//! **Why a process reads it itself.** systemd keeps a unit's peak while the
//! unit stays loaded (`MemoryPeak`), and says it as the unit stops --
//! `<unit>: Consumed 1.2s CPU time, 2.4M memory peak.` -- only where the
//! unit used more than a second of processor time, 64 MiB of memory or a
//! mebibyte of a disk it counts (systemd 257, `unit_log_resources`,
//! `MENTIONWORTHY_*`); below that, at debug level, which no console shows.
//! A unit instantiated for one connection is unloaded once it ends, and a
//! machine that reboots after its work keeps nothing: what such a unit held
//! is known only where it is said, and a small unit is said by chance. A
//! process of the unit that reads the group's peak as it ends says it every
//! time.
//!
//! **What the number holds.** The group's high-water mark since systemd
//! made it, as the kernel charges it: every process the unit ran until the
//! reading -- a command before this one, an `ExecCondition=` among them --,
//! their page cache and the kernel's objects for them; the same number
//! systemd's `MemoryPeak` is read from. Not what a command of the unit
//! holds after the reading: a process reads it as its unit's last command
//! ends, or says only what its unit held until then.
//!
//! **The line.** [`Peak`]'s `Display`, `<unit> held at most <bytes> bytes`,
//! is the one form it is said in, and [`Peak::said_in`] the one reader of a
//! line that says it: what a test reads on a machine's console.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::unit;

/// What a group's `memory.peak` file is called, under the group's path.
pub const FILE: &str = "memory.peak";

/// What stands between the unit and the bytes in the line a peak is said
/// in.
const HELD: &str = " held at most ";

/// What ends the line a peak is said in.
const BYTES: &str = " bytes";

/// The most a unit of the system's service manager held until it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peak {
    /// The unit, as `atomos-update-receive@1-10.0.2.15:7443-10.0.2.2:43792.service`.
    pub unit: String,
    /// The bytes.
    pub bytes: u64,
}

/// Why the peak of the process's own unit could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file could not be read.
    #[error("{path} could not be read")]
    Unreadable {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The process's `cgroup` file names no group.
    #[error("the process's group")]
    Ungrouped(#[source] unit::Error),
    /// The group's `memory.peak` says no number of bytes as the kernel
    /// writes one.
    #[error("{path} says no number of bytes: {said:?}")]
    Unnumbered {
        /// The file.
        path: PathBuf,
        /// What it says, its first characters.
        said: String,
    },
}

/// The characters of a file an error repeats at most.
const QUOTED: usize = 32;

impl Peak {
    /// What the unit of the system's service manager the process runs in
    /// held at most until now, its files read under `processes` (`/proc`
    /// on a machine: `self/cgroup`) and `groups` (`/sys/fs/cgroup`: the
    /// group's [`FILE`]). `None` where the process's group is no unit's
    /// own ([`unit::Group::system`]): a group a unit made below its own --
    /// a person's manager's scopes and services among them --, a slice,
    /// the root. A person's login session is a scope of the system's
    /// manager, and its peak is said as any unit's.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] where a file does not read -- a unit confined
    /// from the groups' file system --, [`Error::Ungrouped`] where the
    /// `cgroup` file names no group, and [`Error::Unnumbered`] where the
    /// group's peak is no number.
    pub fn own(processes: &Path, groups: &Path) -> Result<Option<Self>, Error> {
        let file = processes.join("self").join("cgroup");
        let text = read(&file)?;
        let group = unit::group(&text).map_err(Error::Ungrouped)?;
        let Some(placement) = group.system() else {
            return Ok(None);
        };
        // The group's path is absolute and every component one: joined
        // below the groups' root, it names a file there and nowhere else.
        let file = groups.join(group.path().trim_start_matches('/')).join(FILE);
        let said = read(&file)?;
        let bytes = bytes(&said).ok_or_else(|| Error::Unnumbered {
            said: said.chars().take(QUOTED).collect(),
            path: file.clone(),
        })?;
        Ok(Some(Self {
            unit: placement.unit,
            bytes,
        }))
    }

    /// The peak `line` says in the form [`Peak`]'s `Display` writes, where
    /// it ends in it -- the unit the last word before ` held at most `,
    /// whatever a console or the journal wrote before it --, or where a
    /// record of the kernel's follows it: `None` for a line that says none.
    ///
    /// A record the kernel prints on a serial console goes out between two
    /// writes of a process to it, so it can stand between a line journald
    /// forwards and that line's end (QEMU, 2026-12-27: the trial
    /// generator's record after `... held at most 39399424 bytes`).
    #[must_use]
    pub fn said_in(line: &str) -> Option<Self> {
        let (before, after) = line.trim_end().rsplit_once(HELD)?;
        let unit = before.rsplit(char::is_whitespace).next()?;
        let (digits, rest) = after.split_once(BYTES)?;
        let bytes = number(digits)?;
        (!unit.is_empty() && (rest.is_empty() || begins_a_kernel_record(rest))).then(|| Self {
            unit: unit.to_owned(),
            bytes,
        })
    }
}

impl fmt::Display for Peak {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}{HELD}{}{BYTES}", self.unit, self.bytes)
    }
}

/// Whether `text` begins a record the kernel prints on a console: its
/// time since the start, `[<seconds>.<microseconds>]`, the seconds padded
/// with spaces before them (`printk`'s `print_time`).
fn begins_a_kernel_record(text: &str) -> bool {
    let Some((time, _)) = text.strip_prefix('[').and_then(|rest| rest.split_once(']')) else {
        return false;
    };
    let Some((seconds, microseconds)) = time.trim_start_matches(' ').split_once('.') else {
        return false;
    };
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    digits(seconds) && digits(microseconds) && microseconds.len() == 6
}

/// The bytes a group's file, `written`, says: a [`number`] and its one
/// line's end.
fn bytes(written: &str) -> Option<u64> {
    number(written.strip_suffix('\n').unwrap_or(written))
}

/// The number `digits` says as the kernel writes one -- decimal digits
/// alone, no sign, no leading nought but nought itself --: `None` for
/// anything else.
fn number(digits: &str) -> Option<u64> {
    let as_written = !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'));
    as_written.then(|| digits.parse().ok()).flatten()
}

/// The text of `path`.
fn read(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|source| Error::Unreadable {
        path: path.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use proptest::prelude::*;

    use super::{Error, Peak, bytes};

    /// A machine's `/proc` and `/sys/fs/cgroup` in `at`: the process in
    /// `group`, whose `memory.peak` says `peak` where it is given.
    fn machine(at: &Path, group: &str, peak: Option<&str>) {
        let processes = at.join("proc/self");
        std::fs::create_dir_all(&processes).expect("made");
        std::fs::write(processes.join("cgroup"), format!("0::{group}\n")).expect("written");
        if let Some(peak) = peak {
            let directory = at.join("groups").join(group.trim_start_matches('/'));
            std::fs::create_dir_all(&directory).expect("made");
            std::fs::write(directory.join("memory.peak"), peak).expect("written");
        }
    }

    /// The peak of the process's own unit, as [`machine`] laid it in `at`.
    fn own(at: &Path) -> Result<Option<Peak>, Error> {
        Peak::own(&at.join("proc"), &at.join("groups"))
    }

    /// Verifies: REQ-UPDATE-227. Technique: partition. Oracle: specification.
    ///
    /// The valid class of the groups a process's `cgroup` file names
    /// (cgroups(7)): a unit's own group, a service instantiated for one
    /// connection and a scope -- a person's login session is one of the
    /// system's manager --, its peak named by its unit.
    #[test]
    fn a_unit_s_own_process_reads_its_group_s_peak_by_its_unit_s_name() {
        for (slices, unit) in [
            (
                "/base.slice/base-agent.slice/",
                "atomos-update-receive@1-10.0.2.15:7443-10.0.2.2:43792.service",
            ),
            ("/user.slice/user-1000.slice/", "session-3.scope"),
        ] {
            let at = atomos_syscall_process::temporary::TemporaryDirectory::for_test(option_env!(
                "CARGO_TARGET_TMPDIR"
            ))
            .expect("a directory of the test's own");
            machine(at.path(), &format!("{slices}{unit}"), Some("2621440\n"));
            let peak = own(at.path()).expect("read");
            assert_eq!(
                peak,
                Some(Peak {
                    unit: unit.to_owned(),
                    bytes: 2_621_440
                })
            );
        }
    }

    /// Verifies: REQ-UPDATE-227. Technique: partition. Oracle: specification.
    ///
    /// Each class of a group that is no unit's own -- below a unit, a
    /// slice, the root -- has no peak to say, whatever its file holds.
    #[test]
    fn a_process_in_no_unit_s_own_group_has_no_peak_to_say() {
        for group in [
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app-x.scope",
            "/base.slice/base-agent.slice",
            "/system.slice/delegating.service/inner",
            "/",
        ] {
            let at = atomos_syscall_process::temporary::TemporaryDirectory::for_test(option_env!(
                "CARGO_TARGET_TMPDIR"
            ))
            .expect("a directory of the test's own");
            // A peak there all the same, which is no unit's.
            machine(at.path(), group, Some("4096\n"));
            assert!(matches!(own(at.path()), Ok(None)), "{group}");
        }
    }

    /// Verifies: REQ-UPDATE-227. Technique: fault-injection. Oracle:
    /// specification.
    ///
    /// Every failure the reader distinguishes, injected: the peak's file
    /// missing or no number, the `cgroup` file of no unified hierarchy or
    /// missing.
    #[test]
    fn a_peak_that_does_not_read_is_an_error_naming_its_file() {
        let at = atomos_syscall_process::temporary::TemporaryDirectory::for_test(option_env!(
            "CARGO_TARGET_TMPDIR"
        ))
        .expect("a directory of the test's own");
        let group = "/base.slice/atomos-update-hardware.service";
        machine(at.path(), group, None);
        let file = at
            .path()
            .join("groups")
            .join(&group[1..])
            .join("memory.peak");
        assert!(matches!(own(at.path()), Err(Error::Unreadable { ref path, .. }) if *path == file));
        machine(at.path(), group, Some("max\n"));
        let unnumbered = own(at.path()).map_err(|error| atomos_error::said(&error));
        assert_eq!(
            unnumbered,
            Err(format!(
                "{} says no number of bytes: \"max\\n\"",
                file.display()
            ))
        );
        let ungrouped = atomos_syscall_process::temporary::TemporaryDirectory::for_test(
            option_env!("CARGO_TARGET_TMPDIR"),
        )
        .expect("a directory of the test's own");
        let processes = ungrouped.path().join("proc/self");
        std::fs::create_dir_all(&processes).expect("made");
        std::fs::write(processes.join("cgroup"), "1:name=systemd:/x\n").expect("written");
        assert!(matches!(own(ungrouped.path()), Err(Error::Ungrouped(_))));
        let unread = atomos_syscall_process::temporary::TemporaryDirectory::for_test(option_env!(
            "CARGO_TARGET_TMPDIR"
        ))
        .expect("a directory of the test's own");
        assert!(matches!(
            own(unread.path()),
            Err(Error::Unreadable { ref path, .. }) if path.ends_with("proc/self/cgroup")
        ));
    }

    /// Verifies: REQ-UPDATE-227. Technique: syntax. Oracle: specification,
    /// relation.
    ///
    /// The one form a peak is said in, read back from a console's line
    /// whatever stands before it and where a record of the kernel's stands
    /// after it, and each production of it mutated once read as none.
    #[test]
    fn a_peak_is_said_in_one_form_and_read_back_from_a_console_s_line() {
        let peak = Peak {
            unit: "atomos-update-push-a@0-1991-345.service".to_owned(),
            bytes: 39_007_028,
        };
        let said = peak.to_string();
        assert_eq!(
            said,
            "atomos-update-push-a@0-1991-345.service held at most 39007028 bytes"
        );
        assert_eq!(Peak::said_in(&said), Some(peak.clone()));
        let console = format!("[   39.704988] atomos-update[1991]: atomos-update: {said}\r");
        assert_eq!(Peak::said_in(&console), Some(peak.clone()));
        // A record of the kernel's printed between the line and its end.
        let interrupted = format!(
            "[   23.612458] atomos-update[1572]: atomos-update: {said}[   24.035416] \
             atomos-trial-generator: the boot was counted\r"
        );
        assert_eq!(Peak::said_in(&interrupted), Some(peak));
        for line in [
            "",
            "atomos-update: the push of tester ended: written 20261226t0421z",
            " held at most 12 bytes",
            "x.service held at most bytes",
            "x.service held at most 12",
            "x.service held at most 012 bytes",
            "x.service held at most -12 bytes",
            "x.service held at most 12 bytes, and more",
            "x.service held at most 12 bytes[   24.0354] a record",
            "x.service held at most 12 bytes[   .035416] a record",
            "x.service held at most 12 bytes[   24.035416 a record",
            "x.service held at most 12 bytes[   24] a record",
            "x.service held at most 12 bytes[   2x.035416] a record",
            "x.service held at most 12 bytes[   24.03541] a record",
            "x.service: Consumed 1.045s CPU time, 2.4M memory peak.",
        ] {
            assert_eq!(Peak::said_in(line), None, "{line:?}");
        }
    }

    /// Verifies: REQ-UPDATE-227. Technique: boundary, syntax. Oracle:
    /// specification.
    ///
    /// A number as the kernel writes one, at the bounds of 64 bits, and
    /// each way of writing it otherwise refused.
    #[test]
    fn a_number_reads_only_as_the_kernel_writes_it() {
        assert_eq!(bytes("0\n"), Some(0));
        assert_eq!(bytes("18446744073709551615\n"), Some(u64::MAX));
        for written in [
            "",
            "\n",
            "+1\n",
            "01\n",
            " 1\n",
            "1 \n",
            "1\n\n",
            "max\n",
            "18446744073709551616\n",
        ] {
            assert_eq!(bytes(written), None, "{written:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-UPDATE-227. Technique: property. Oracle: relation.
        #[test]
        fn a_peak_said_reads_back_as_itself(
            unit in "[a-zA-Z0-9:_.@\\\\-]{1,64}",
            bytes in any::<u64>(),
            before in "\\PC{0,40}",
            seconds in 0_u32..100_000,
            microseconds in 0_u32..1_000_000,
            record in "\\PC{0,40}",
        ) {
            let peak = Peak { unit, bytes };
            let line = format!("{before} {peak}");
            prop_assert_eq!(Peak::said_in(&line), Some(peak.clone()));
            let interrupted = format!("{line}[{seconds:>5}.{microseconds:06}] {record}");
            prop_assert_eq!(Peak::said_in(&interrupted), Some(peak));
        }

        /// Verifies: REQ-UPDATE-227. Technique: property. Oracle: invariant.
        #[test]
        fn any_line_reads_or_is_refused_never_a_panic(line in "\\PC{0,200}") {
            if let Some(peak) = Peak::said_in(&line) {
                prop_assert!(line.contains(&peak.to_string()));
            }
        }
    }
}
