// SPDX-License-Identifier: Apache-2.0

//! What each part of the machine held at most (`memory` on the daemon's
//! line, docs/boot/testd.md): every unit's memory peak as systemd keeps it
//! -- a oneshot's too, which systemd keeps while the unit stays loaded --
//! ZFS's ARC as OpenZFS counts it, and the kernel's account of the whole.
//! Read once a test has asked everything of the machine, it is what the
//! hardware requirements count each built part by (decision 0099,
//! `atomos_config::requirements`): measured where the part runs, never
//! estimated.
//!
//! The same reader answers `memory-peak <unit> <bytes> [<subgroup>]`
//! (decision 0148): the unit's peak, as systemd keeps it, is no more than
//! the bytes the image's hardware requirements say it needs at the least
//! (Q-505). It is systemd's property and not the control group's
//! `memory.peak`: a unit that has ended -- a oneshot, a job -- has no
//! control group left, and systemd keeps its peak while it stays loaded.
//! One source for the line and the claim, for running and ended units
//! alike. Where a running unit delegates its group and its own processes
//! run in a subgroup of it (`DelegateSubgroup=`), the subgroup's peak is
//! asked instead: the kernel's `memory.peak` of it, in the group systemd
//! says is the unit's, which systemd keeps no property of -- the groups the
//! unit makes beside it for others not counted (a container host's pods,
//! roadmap M11.22).
//!
//! What no readout can ask -- an instance for one connection, unloaded as
//! it ends, and a unit of a machine that reboots after it -- says its own
//! peak as it ends where a test holds it to a share: every part of the
//! updater, by its group's `memory.peak`, the counter systemd's property is
//! read from (`atomos_peer::peak`; measurement 0240, amended 2026-12-26).

use std::path::Path;
use std::time::Duration;

use atomos_quantity_notation::{Memory, Rounding};
use atomos_syscall_process::control_group::{self, Group};
use atomos_test_world::said::{self, Part};

use crate::answer::{Answer, output_within};

/// How long systemd is given to say every unit's peak.
const PATIENCE: Duration = Duration::from_secs(30);

/// The kind of the claim it answers.
pub(crate) const KIND: &str = "memory-peak";

/// The command that says one unit's peak and its control group, the
/// unit's name after it.
const SHOWING_ONE: &[&str] = &[
    "systemctl",
    "show",
    "--property=Id,MemoryPeak,ControlGroup",
    "--",
];

/// Where the kernel's control groups are, which a unit's control group, as
/// systemd says it, is a path below.
const GROUPS: &str = "/sys/fs/cgroup";

/// `memory-peak` asked with `fields`: none where they are not a unit, a
/// number of bytes and perhaps a subgroup.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    let groups = Path::new(GROUPS);
    match (kind, fields) {
        (KIND, [unit, most]) => Some(peak(SHOWING_ONE, groups, unit, None, most)),
        (KIND, [unit, most, subgroup]) => {
            Some(peak(SHOWING_ONE, groups, unit, Some(subgroup), most))
        }
        _ => None,
    }
}

/// The peak of `unit`, as `showing` with the unit's name after it says
/// it -- or of its `subgroup` where one is given, as the kernel says it in
/// the unit's control group below `groups` -- held to `most` bytes --
/// refused, nothing asked, where the unit is no service's name, the
/// subgroup no name of one part or `most` no number.
fn peak(showing: &[&str], groups: &Path, unit: &str, subgroup: Option<&str>, most: &str) -> Answer {
    let named = unit.ends_with(".service")
        && !unit.starts_with(['.', '-'])
        && !unit.contains(['/', '\0'])
        && unit != ".service";
    if !named {
        return Answer::Failed(format!("`{unit}` is no service's unit"));
    }
    if let Some(subgroup) = subgroup
        && (subgroup.is_empty() || subgroup.starts_with('.') || subgroup.contains(['/', '\0']))
    {
        return Answer::Failed(format!(
            "`{subgroup}` is no subgroup of a unit's, one directory of its group"
        ));
    }
    let Ok(most) = most.parse::<u64>() else {
        return Answer::Failed(format!("`{most}` is no number of bytes"));
    };
    let asked: Vec<&str> = showing.iter().copied().chain([unit]).collect();
    let shown = match output_within(&asked, PATIENCE) {
        Ok(ran) if ran.worked => ran.printed,
        Ok(ran) => return Answer::Failed(format!("{}: {}", asked.join(" "), ran.said.trim())),
        Err(why) => {
            return Answer::from(why).reworded(|why| format!("{}: {why}", asked.join(" ")));
        }
    };
    let (bytes, unit) = match subgroup {
        None => {
            let Some(bytes) = units(&shown, "MemoryPeak")
                .into_iter()
                .find_map(|(id, bytes)| (id == unit).then_some(bytes))
            else {
                return Answer::Failed(format!(
                    "systemd keeps no peak of {unit}: it has not run since it was loaded, or \
                     its memory is not counted"
                ));
            };
            (bytes, unit.to_owned())
        }
        Some(subgroup) => match subgroup_peak(&shown, groups, unit, subgroup) {
            Ok(bytes) => (bytes, format!("{unit}'s {subgroup}")),
            Err(why) => return Answer::Failed(why),
        },
    };
    // What it took rounded up, what it may rounded down: never less taken
    // or more allowed than the bytes say (§5d rule 55).
    let english = &atomos_quantity_notation::Notation::ENGLISH;
    let said = format!(
        "{unit} took {bytes} bytes ({}) at its most, of {most} ({}) it may",
        Memory(bytes).written_rounded(Rounding::Up, english),
        Memory(most).written_rounded(Rounding::Down, english)
    );
    if bytes <= most {
        Answer::Measured(said)
    } else {
        Answer::Failed(format!(
            "{said}: the image's requirements say less than it takes"
        ))
    }
}

/// The peak of `subgroup` of `unit`'s control group, as systemd says it in
/// `shown`, below `groups`: the kernel's `memory.peak` of it, read by the
/// one reader of a group's memory ([`Group::memory_peak`]); or why it was
/// not read.
fn subgroup_peak(shown: &str, groups: &Path, unit: &str, subgroup: &str) -> Result<u64, String> {
    let group = said_of_each(shown, "ControlGroup")
        .find_map(|(id, group)| (id == unit).then_some(group))
        .filter(|group| !group.is_empty())
        .ok_or_else(|| format!("systemd places {unit} in no control group: it is not running"))?;
    Group::at(groups.join(group.trim_start_matches('/')).join(subgroup))
        .memory_peak()
        .map_err(|error| {
            // Only a file that is not there says why it is not: a subgroup
            // not yet made, or a kernel before 5.19 that writes no peak.
            let why = match &error {
                control_group::Error::Io { source, .. }
                    if source.kind() == std::io::ErrorKind::NotFound =>
                {
                    " -- it has not started, or the kernel keeps no peak"
                }
                _ => "",
            };
            format!(
                "{unit}'s {subgroup}'s peak was not read: {}{why}",
                atomos_error::said(&error)
            )
        })
}

/// Every unit of `shown` -- what `systemctl show
/// --property=Id,MemoryPeak,MemoryCurrent` says, a record a unit -- with
/// what systemd says of it as `property`, `MemoryPeak` or `MemoryCurrent`,
/// in bytes: none for a unit that has none, `[not set]` where its memory is
/// not counted, or a unit that never ran.
pub(crate) fn units(shown: &str, property: &str) -> Vec<(String, u64)> {
    said_of_each(shown, property)
        .filter_map(|(unit, said)| Some((unit.to_owned(), said.parse().ok()?)))
        .collect()
}

/// Each unit of `shown`, as [`units`] reads it, with what systemd says of
/// it as `property`, where it says one.
fn said_of_each<'a>(
    shown: &'a str,
    property: &'a str,
) -> impl Iterator<Item = (&'a str, &'a str)> + 'a {
    shown.split("\n\n").filter_map(move |record| {
        let field = |name: &str| {
            record
                .lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
        };
        Some((field("Id")?, field(property)?))
    })
}

/// Every counter of `arcstats` -- OpenZFS's kstat of its ARC: a header,
/// a line of column names, then `<name> <type> <value>` -- whose value is a
/// number, by its name.
pub(crate) fn arc(arcstats: &str) -> Vec<(String, u64)> {
    arcstats
        .lines()
        .skip(2)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (name, _, value) = (fields.next()?, fields.next()?, fields.next()?);
            Some((name.to_owned(), value.parse().ok()?))
        })
        .collect()
}

/// Every line of `meminfo` -- the kernel's `/proc/meminfo` -- in bytes,
/// where it is said in kB, and as it is where it is a count.
pub(crate) fn meminfo(meminfo: &str) -> Vec<(String, u64)> {
    meminfo
        .lines()
        .filter_map(|line| {
            let (name, rest) = line.split_once(':')?;
            let mut words = rest.split_whitespace();
            let value: u64 = words.next()?.parse().ok()?;
            let value = match words.next() {
                Some("kB") => value.saturating_mul(1024),
                Some(_) => return None,
                None => value,
            };
            Some((name.to_owned(), value))
        })
        .collect()
}

/// What each cache of the kernel's slab allocator holds, by its name, in
/// bytes: of `slabinfo` -- the kernel's `/proc/slabinfo`, two lines of
/// header, then `<name> <active> <objects> <size> <per slab> <pages per
/// slab> : tunables ... : slabdata <active slabs> <slabs> <shared>` -- its
/// slabs, each as many pages as it says; none for a cache that holds none.
pub(crate) fn slabs(slabinfo: &str) -> Vec<(String, u64)> {
    slabinfo
        .lines()
        .skip(2)
        .filter_map(|line| {
            let (cache, data) = line.split_once(": slabdata ")?;
            let mut cache = cache.split_whitespace();
            let name = cache.next()?;
            let pages: u64 = cache.nth(4)?.parse().ok()?;
            let slabs: u64 = data.split_whitespace().nth(1)?.parse().ok()?;
            let bytes = slabs.saturating_mul(pages).saturating_mul(PAGE);
            (bytes > 0).then(|| (name.to_owned(), bytes))
        })
        .collect()
}

/// The bytes of a page, as the kernel counts a slab's.
const PAGE: u64 = 4096;

/// The lines that say `read`: one for each number of each part.
pub(crate) fn said(read: &[(Part, Vec<(String, u64)>)]) -> Vec<String> {
    read.iter()
        .flat_map(|(part, numbers)| {
            numbers.iter().map(move |(name, value)| {
                said::Memory::Held {
                    part: *part,
                    name: name.clone(),
                    value: *value,
                }
                .written()
            })
        })
        .collect()
}

/// Where the machine says what it holds: the command that says every
/// unit's peak and what it holds now, OpenZFS's kstat of its ARC, the
/// kernel's account and its slab allocator's, and the memory the machine
/// was given.
pub(crate) struct Machine<'a> {
    /// The command that says each unit's peak and what it holds now, as
    /// `systemctl show --property=Id,MemoryPeak,MemoryCurrent` does.
    pub(crate) showing: &'a [&'a str],
    /// OpenZFS's kstat of its ARC, which a machine without a pool has not.
    pub(crate) arcstats: &'a str,
    /// The kernel's account of the memory.
    pub(crate) meminfo: &'a str,
    /// The kernel's account of its slab allocator's caches.
    pub(crate) slabinfo: &'a str,
    /// The root whose `/sys/devices/system/memory` says the memory the
    /// machine was given, as its hardware is judged by.
    pub(crate) root: &'a str,
    /// Where the control groups are, whose `memory.stat` says what each
    /// unit's holds that is not available.
    pub(crate) groups: &'a str,
}

/// The machine the daemon runs on: every service, slice and scope systemd
/// has loaded, active or not -- what the control groups of the machine are,
/// and a oneshot's that ended, which a pattern alone leaves out.
pub(crate) const MACHINE: Machine<'static> = Machine {
    showing: &[
        "systemctl",
        "show",
        "--all",
        "--property=Id,MemoryPeak,MemoryCurrent,ControlGroup",
        "--",
        "*.service",
        "*.slice",
        "*.scope",
    ],
    arcstats: "/proc/spl/kstat/zfs/arcstats",
    meminfo: "/proc/meminfo",
    slabinfo: "/proc/slabinfo",
    root: "/",
    groups: "/sys/fs/cgroup",
};

/// What `machine` held, a line each: each unit's peak and what it holds
/// now, the ARC's counters where ZFS is loaded, the kernel's account and its
/// slab allocator's, the
/// memory the machine was given -- a line of why for what could not be
/// read -- and a line that says every part was after the last ([`said::Memory`]).
pub(crate) fn told(machine: &Machine<'_>) -> Vec<String> {
    let mut failed = Vec::new();
    let shown = match output_within(machine.showing, PATIENCE) {
        Ok(ran) if ran.worked => ran.printed,
        Ok(ran) => {
            failed.push(format!(
                "{}: {}",
                machine.showing.join(" "),
                ran.said.trim()
            ));
            String::new()
        }
        Err(why) => {
            failed.push(format!("{}: {why}", machine.showing.join(" ")));
            String::new()
        }
    };
    let given = match atomos_hardware::inventory::memory(std::path::Path::new(machine.root)) {
        Ok(given) => vec![("given".to_owned(), given)],
        Err(error) => {
            failed.push(atomos_error::said(&error));
            Vec::new()
        }
    };
    let mut read = |path: &str, absent: bool| match std::fs::read_to_string(path) {
        Ok(read) => Some(read),
        Err(error) if absent && error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            failed.push(format!("{path}: {}", atomos_error::said(&error)));
            None
        }
    };
    // A machine without a pool loads no ZFS, and has no ARC to say.
    let arcstats = read(machine.arcstats, true).map_or_else(Vec::new, |read| arc(&read));
    let kernel = read(machine.meminfo, false).map_or_else(Vec::new, |read| meminfo(&read));
    let caches = read(machine.slabinfo, false).map_or_else(Vec::new, |read| slabs(&read));
    // What each unit's group holds that the kernel cannot take back at once,
    // by the one reader of it ([`Group::memory_held`]): its anonymous and
    // shared memory and the kernel's for it, not its cache. A unit whose
    // group is gone since systemd said it, and the root, which counts no
    // `memory.current`, hold nothing to say.
    let groups = Path::new(machine.groups);
    let unavailable: Vec<(String, u64)> = said_of_each(&shown, "ControlGroup")
        .filter(|(_, group)| !group.is_empty())
        .filter_map(|(unit, group)| {
            match Group::at(groups.join(group.trim_start_matches('/'))).memory_held() {
                Ok(held) => Some((unit.to_owned(), held)),
                Err(control_group::Error::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound =>
                {
                    None
                }
                Err(error) => {
                    failed.push(atomos_error::said(&error));
                    None
                }
            }
        })
        .collect();
    failed
        .into_iter()
        .map(|why| said::Memory::Failed(why).written())
        .chain(said(&[
            (Part::Unit, units(&shown, "MemoryPeak")),
            (Part::Now, units(&shown, "MemoryCurrent")),
            (Part::Used, unavailable),
            (Part::Arc, arcstats),
            (Part::Meminfo, kernel),
            (Part::Slab, caches),
            (Part::Machine, given),
        ]))
        .chain(std::iter::once(said::Memory::Done.written()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{KIND, Machine, Part, about, arc, meminfo, peak, said, slabs, told, units};
    use crate::answer::Answer;

    /// A stand-in for systemd that says the unit asked of had `bytes` at its
    /// most, as `systemctl show --property=Id,MemoryPeak,ControlGroup` does
    /// of a unit that has ended.
    fn showing(bytes: &str) -> [String; 2] {
        [
            "printf".to_owned(),
            format!("Id=%s\nMemoryPeak={bytes}\nControlGroup=\n"),
        ]
    }

    /// [`peak`] of a whole unit, which reads no control group.
    fn whole(showing: &[&str], unit: &str, most: &str) -> Answer {
        peak(
            showing,
            std::path::Path::new("/nonexistent"),
            unit,
            None,
            most,
        )
    }

    #[test]
    fn a_peak_within_the_most_is_measured_and_one_above_it_fails() {
        let shown = showing("1073741824");
        let shown = [shown[0].as_str(), shown[1].as_str()];
        assert_eq!(
            whole(&shown, "k3s.service", "2147483648"),
            Answer::Measured(
                "k3s.service took 1073741824 bytes (1\u{a0}GiB) at its most, of 2147483648 \
                 (2\u{a0}GiB) it may"
                    .to_owned()
            )
        );
        // The most, to the byte, is within it.
        assert!(matches!(
            whole(&shown, "k3s.service", "1073741824"),
            Answer::Measured(_)
        ));
        let Answer::Failed(why) = whole(&shown, "k3s.service", "1073741823") else {
            panic!("a byte above the most");
        };
        assert!(
            why.ends_with(
                "(1023\u{a0}MiB) it may: the image's requirements say less than it takes"
            ),
            "{why}"
        );
    }

    #[test]
    fn what_is_no_peak_or_no_unit_is_said_and_never_held() {
        let failed = |showing: &[&str], unit: &str, most: &str| match whole(showing, unit, most) {
            Answer::Failed(why) => why,
            other => panic!("{unit} {most}: {other:?}"),
        };
        let counted = showing("5");
        let counted = [counted[0].as_str(), counted[1].as_str()];
        assert_eq!(
            failed(&counted, "k3s.service", "much"),
            "`much` is no number of bytes"
        );
        for unit in [
            "k3s",
            "../k3s.service",
            "a/k3s.service",
            ".service",
            ".k3s.service",
            "--all.service",
        ] {
            assert_eq!(
                failed(&counted, unit, "1"),
                format!("`{unit}` is no service's unit"),
                "{unit}"
            );
        }
        // A unit never run, or whose memory is not counted, and one whose
        // record names another unit: no peak, never held.
        for unsaid in ["[not set]", "infinity"] {
            let silent = showing(unsaid);
            let silent = [silent[0].as_str(), silent[1].as_str()];
            assert!(
                failed(&silent, "k3s.service", "1").starts_with("systemd keeps no peak of"),
                "{unsaid}"
            );
        }
        assert!(
            failed(
                &["printf", "Id=other.service\nMemoryPeak=1\n"],
                "k3s.service",
                "1"
            )
            .starts_with("systemd keeps no peak of k3s.service")
        );
        // systemd refusing, and no program to ask.
        assert!(failed(&["false"], "k3s.service", "1").starts_with("false k3s.service: "));
        assert!(
            failed(&["/nonexistent/systemctl"], "k3s.service", "1")
                .starts_with("/nonexistent/systemctl k3s.service: ")
        );
    }

    /// A unit that delegates its group is asked of its own processes'
    /// subgroup, in the group systemd says is the unit's: the pods beside
    /// it not counted; a subgroup that is no name of one part refused before
    /// anything is asked, and a unit systemd places in no group, or a
    /// subgroup the kernel keeps no peak of, never held.
    ///
    /// Technique: equivalence classes, error guessing.
    #[test]
    fn a_subgroup_s_peak_is_its_own() {
        let groups = tempfile::tempdir().expect("a directory of the test's own");
        let own = groups.path().join("workload.slice/k3s.service/supervisor");
        std::fs::create_dir_all(&own).expect("its subgroup");
        std::fs::write(own.join("../memory.peak"), "9999\n").expect("written");
        std::fs::write(own.join("memory.peak"), "1048576\n").expect("written");
        let placed = [
            "printf",
            "Id=%s\nMemoryPeak=9999\nControlGroup=/workload.slice/k3s.service\n",
        ];
        assert_eq!(
            peak(
                &placed,
                groups.path(),
                "k3s.service",
                Some("supervisor"),
                "1048576"
            ),
            Answer::Measured(
                "k3s.service's supervisor took 1048576 bytes (1\u{a0}MiB) at its most, of \
                 1048576 (1\u{a0}MiB) it may"
                    .to_owned()
            )
        );
        for subgroup in ["", ".", "..", "a/b", "a\0"] {
            assert_eq!(
                peak(
                    &["false"],
                    groups.path(),
                    "k3s.service",
                    Some(subgroup),
                    "1"
                ),
                Answer::Failed(format!(
                    "`{subgroup}` is no subgroup of a unit's, one directory of its group"
                )),
                "{subgroup:?}"
            );
        }
        let Answer::Failed(why) = peak(&placed, groups.path(), "k3s.service", Some("absent"), "1")
        else {
            panic!("a subgroup the kernel keeps no peak of");
        };
        assert!(
            why.starts_with("k3s.service's absent's peak was not read: ")
                && why.ends_with(" -- it has not started, or the kernel keeps no peak"),
            "{why}"
        );
        let ended = showing("5");
        let ended = [ended[0].as_str(), ended[1].as_str()];
        assert_eq!(
            peak(
                &ended,
                groups.path(),
                "k3s.service",
                Some("supervisor"),
                "1"
            ),
            Answer::Failed(
                "systemd places k3s.service in no control group: it is not running".to_owned()
            )
        );
        std::fs::write(own.join("memory.peak"), "a lot\n").expect("written");
        let Answer::Failed(why) = peak(
            &placed,
            groups.path(),
            "k3s.service",
            Some("supervisor"),
            "1",
        ) else {
            panic!("no number");
        };
        assert!(
            why.contains(
                "says no peak its reader can take: `a lot\\n` is no count of bytes on a line of \
                 its own"
            ) && !why.contains("it has not started"),
            "{why}"
        );
    }

    #[test]
    fn only_its_kind_with_two_or_three_fields_is_answered() {
        assert!(about(KIND, &["k3s.service"]).is_none());
        assert!(about(KIND, &["k3s.service", "1", "supervisor", "more"]).is_none());
        assert!(matches!(
            about(KIND, &["atomos-never-started.service", "1", "supervisor"]),
            Some(Answer::Failed(_))
        ));
        assert!(about("hardware-seen", &["k3s.service", "1"]).is_none());
        // A unit this machine has never started: asked of systemd, which
        // keeps no peak of it -- or is not there to ask.
        assert!(matches!(
            about(KIND, &["atomos-never-started.service", "1"]),
            Some(Answer::Failed(_))
        ));
    }

    #[test]
    fn every_unit_with_a_peak_is_said_by_its_name_and_none_without() {
        // As systemd 257 says them: a running service, a oneshot whose
        // control group is gone and whose peak it kept, a unit whose memory
        // is not counted, and a unit that never ran.
        let shown = "Id=atomos-kea@private.service\nMemoryPeak=14680064\n\
                     MemoryCurrent=9437184\n\n\
                     Id=nftables.service\nMemoryPeak=5242880\nMemoryCurrent=[not set]\n\n\
                     Id=init.scope\nMemoryPeak=[not set]\nMemoryCurrent=[not set]\n\n\
                     Id=never.service\nMemoryPeak=infinity\nMemoryCurrent=infinity\n";
        assert_eq!(
            units(shown, "MemoryPeak"),
            [
                ("atomos-kea@private.service".to_owned(), 14_680_064),
                ("nftables.service".to_owned(), 5_242_880)
            ]
        );
        // What each holds now: a oneshot that ended holds nothing.
        assert_eq!(
            units(shown, "MemoryCurrent"),
            [("atomos-kea@private.service".to_owned(), 9_437_184)]
        );
        // A record without either field says nothing.
        assert_eq!(
            units("Id=lonely.service\n\nMemoryPeak=1\n", "MemoryPeak"),
            []
        );
    }

    #[test]
    fn the_arc_s_counters_are_read_below_its_header() {
        let arcstats = "13 1 0x01 147 39984 4815162342 4815162343\n\
                        name                            type data\n\
                        hits                            4    1907\n\
                        c_min                           4    67108864\n\
                        size                            4    5523456\n\
                        broken\n";
        assert_eq!(
            arc(arcstats),
            [
                ("hits".to_owned(), 1907),
                ("c_min".to_owned(), 67_108_864),
                ("size".to_owned(), 5_523_456)
            ]
        );
    }

    #[test]
    fn the_kernel_s_account_is_said_in_bytes_and_its_counts_as_they_are() {
        let said = meminfo(
            "MemTotal:        2026220 kB\nHugePages_Total:       0\nOdd:   1 pages\nNone:\n",
        );
        assert_eq!(
            said,
            [
                ("MemTotal".to_owned(), 2_026_220 * 1024),
                ("HugePages_Total".to_owned(), 0)
            ]
        );
    }

    #[test]
    fn each_slab_cache_is_said_by_the_pages_of_its_slabs_and_none_that_holds_none() {
        // As Linux 6.12 says it: version, column names, then a cache that
        // holds two slabs of two pages, one that holds none, and a line cut
        // short.
        let slabinfo = "slabinfo - version: 2.1\n\
             # name <active_objs> <num_objs> <objsize> <objperslab> <pagesperslab> \
             : tunables <limit> <batchcount> <sharedfactor> \
             : slabdata <active_slabs> <num_slabs> <sharedavail>\n\
             kmalloc-1k 30 32 1024 16 2 : tunables 0 0 0 : slabdata 2 2 0\n\
             dm_bufio 0 0 64 64 1 : tunables 0 0 0 : slabdata 0 0 0\n\
             cut 1 1\n";
        assert_eq!(slabs(slabinfo), [("kmalloc-1k".to_owned(), 4 * 4096)]);
    }

    #[test]
    fn each_number_is_a_line_of_its_kind() {
        assert_eq!(
            said(&[
                (Part::Unit, vec![("unbound.service".to_owned(), 1)]),
                (Part::Arc, Vec::new()),
                (Part::Meminfo, vec![("MemTotal".to_owned(), 2)])
            ]),
            [
                "TESTD memory unit unbound.service 1",
                "TESTD memory meminfo MemTotal 2"
            ]
        );
    }

    #[test]
    fn a_machine_says_each_number_and_why_it_could_not_say_one_and_ends() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = |name: &str| directory.path().join(name).to_string_lossy().into_owned();
        let (arcstats, kernel, slabinfo) = (at("arcstats"), at("meminfo"), at("slabinfo"));
        std::fs::write(&arcstats, "13 1\nname type data\nc_min 4 33554432\n").expect("written");
        std::fs::write(&kernel, "MemTotal: 1 kB\n").expect("written");
        std::fs::write(
            &slabinfo,
            "slabinfo - version: 2.1\n# name\nkmalloc-64 1 64 64 64 1 : tunables 0 0 0 \
             : slabdata 1 1 0\n",
        )
        .expect("written");
        // Two blocks of 128 MiB, one of them online: the memory given.
        let blocks = directory.path().join("sys/devices/system/memory");
        for (block, online) in [("memory0", "1"), ("memory1", "0")] {
            std::fs::create_dir_all(blocks.join(block)).expect("a block");
            std::fs::write(blocks.join(block).join("online"), format!("{online}\n"))
                .expect("written");
        }
        std::fs::write(blocks.join("block_size_bytes"), "8000000\n").expect("written");
        let root = at("");
        // A group that says what it holds, and one gone since systemd
        // named it.
        let group = directory.path().join("groups/system.slice/unbound.service");
        std::fs::create_dir_all(&group).expect("a group");
        // What it holds the kernel cannot take back at once: 14 charged,
        // less the 8 of files on its lists and its 1 of reclaimable slab.
        std::fs::write(group.join("memory.current"), "14\n").expect("written");
        std::fs::write(
            group.join("memory.stat"),
            "anon 4\nfile 8\nkernel 2\nshmem 0\nactive_file 5\ninactive_file 3\n\
             slab_reclaimable 1\n",
        )
        .expect("written");
        let groups = at("groups");
        let shown = "Id=unbound.service\nMemoryPeak=7\nMemoryCurrent=5\n\
                     ControlGroup=/system.slice/unbound.service\n\n\
                     Id=gone.service\nMemoryPeak=1\nControlGroup=/system.slice/gone.service\n\n\
                     Id=dead.service\nMemoryPeak=[not set]\nControlGroup=\n";
        assert_eq!(
            told(&Machine {
                showing: &["printf", shown],
                arcstats: &arcstats,
                meminfo: &kernel,
                slabinfo: &slabinfo,
                root: &root,
                groups: &groups,
            }),
            [
                "TESTD memory unit unbound.service 7",
                "TESTD memory unit gone.service 1",
                "TESTD memory now unbound.service 5",
                "TESTD memory used unbound.service 5",
                "TESTD memory arc c_min 33554432",
                "TESTD memory meminfo MemTotal 1024",
                "TESTD memory slab kmalloc-64 4096",
                "TESTD memory machine given 134217728",
                "TESTD memory done"
            ]
        );
        // An ARC that is there and cannot be read is said, as ZFS loaded.
        let unreadable = told(&Machine {
            showing: &["printf", shown],
            arcstats: &at(""),
            meminfo: &kernel,
            slabinfo: &slabinfo,
            root: &root,
            groups: &groups,
        });
        assert!(
            unreadable[0].starts_with(&format!("TESTD memory failed\t{}: ", at(""))),
            "{unreadable:?}"
        );
        assert_eq!(unreadable.len(), 9, "{unreadable:?}");
        // systemd refusing, no program to ask, no memory said, no ZFS and no
        // account: each said but the ARC, which a machine without a pool has
        // not, and the readout ended all the same.
        let missing = at("missing");
        for (showing, why) in [
            (&["false"][..], "false: "),
            (&["/nonexistent/systemctl"][..], "/nonexistent/systemctl: "),
        ] {
            let said = told(&Machine {
                showing,
                arcstats: &missing,
                meminfo: &missing,
                slabinfo: &missing,
                root: &missing,
                groups: &missing,
            });
            assert_eq!(said.len(), 5, "{said:?}");
            assert!(
                said[0].starts_with(&format!("TESTD memory failed\t{why}")),
                "{said:?}"
            );
            assert!(
                said[1].starts_with(&format!(
                    "TESTD memory failed\t{missing}/sys/devices/system/memory/block_size_bytes"
                )),
                "{said:?}"
            );
            // The kernel's account, and its slab allocator's.
            for line in &said[2..4] {
                assert!(
                    line.starts_with(&format!("TESTD memory failed\t{missing}: ")),
                    "{said:?}"
                );
            }
            assert_eq!(said[4], "TESTD memory done");
        }
    }

    /// Technique: error guessing (a group whose `memory.stat` says none of
    /// what the kernel takes back). Oracle: specification -- a group whose use cannot be read is said as failed,
    /// never taken for one that holds nothing nor skipped as gone.
    #[test]
    fn a_group_whose_use_cannot_be_read_is_said_failed() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = |name: &str| directory.path().join(name).to_string_lossy().into_owned();
        let half = directory.path().join("groups/system.slice/half.service");
        std::fs::create_dir_all(&half).expect("a group");
        std::fs::write(half.join("memory.current"), "14\n").expect("written");
        std::fs::write(half.join("memory.stat"), "anon 4\nactive_file 5\n").expect("written");
        let missing = at("missing");
        let said = told(&Machine {
            showing: &[
                "printf",
                "Id=half.service\nControlGroup=/system.slice/half.service\n",
            ],
            arcstats: &missing,
            meminfo: &missing,
            slabinfo: &missing,
            root: &missing,
            groups: &at("groups"),
        });
        assert!(
            said.iter()
                .any(|line| line.starts_with("TESTD memory failed\t")
                    && line.contains("half.service/memory.stat")),
            "{said:?}"
        );
        assert!(
            !said
                .iter()
                .any(|line| line.starts_with("TESTD memory used")),
            "{said:?}"
        );
        assert_eq!(said.last().map(String::as_str), Some("TESTD memory done"));
    }
}
