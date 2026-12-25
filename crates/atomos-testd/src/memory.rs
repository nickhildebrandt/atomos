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
//! The same reader answers `memory-peak <unit> <bytes>` (decision 0148):
//! the unit's peak, as systemd keeps it, is no more than the bytes the
//! image's hardware requirements say it needs at the least (Q-505). It is
//! systemd's property and not the control group's `memory.peak`: a unit
//! that has ended -- a oneshot, a job -- has no control group left, and
//! systemd keeps its peak while it stays loaded. One source for the line
//! and the claim, for running and ended units alike.
//!
//! A unit that ended and was unloaded since -- a template's instance,
//! which runs in its layer's slice and leaves no slice of its own behind
//! -- has no peak systemd still keeps: the line says the one systemd
//! recorded in the journal as the unit stopped (its unit-resources entry,
//! `MEMORY_PEAK=`, in bytes), the larger where systemd keeps one too.

use std::time::Duration;

use crate::answer::{Answer, output_within};

/// How long systemd is given to say every unit's peak.
const PATIENCE: Duration = Duration::from_secs(30);

/// The kind of the claim it answers.
pub(crate) const KIND: &str = "memory-peak";

/// The command that says one unit's peak, the unit's name after it.
const SHOWING_ONE: &[&str] = &["systemctl", "show", "--property=Id,MemoryPeak", "--"];

/// A mebibyte, which the answer says the bytes in as well.
const MEBIBYTE: u64 = 1 << 20;

/// `memory-peak` asked with `fields`: none where they are not a unit and a
/// number of bytes.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    match (kind, fields) {
        (KIND, [unit, most]) => Some(peak(SHOWING_ONE, unit, most)),
        _ => None,
    }
}

/// The peak of `unit`, as `showing` with the unit's name after it says
/// it, held to `most` bytes -- refused, nothing asked, where the unit is
/// no service's name or `most` no number.
fn peak(showing: &[&str], unit: &str, most: &str) -> Answer {
    let named = unit.ends_with(".service")
        && !unit.starts_with(['.', '-'])
        && !unit.contains(['/', '\0'])
        && unit != ".service";
    if !named {
        return Answer::Failed(format!("`{unit}` is no service's unit"));
    }
    let Ok(most) = most.parse::<u64>() else {
        return Answer::Failed(format!("`{most}` is no number of bytes"));
    };
    let asked: Vec<&str> = showing.iter().copied().chain([unit]).collect();
    let shown = match output_within(&asked, PATIENCE) {
        Ok(ran) if ran.worked => ran.printed,
        Ok(ran) => return Answer::Failed(format!("{}: {}", asked.join(" "), ran.said.trim())),
        Err(why) => return Answer::Failed(format!("{}: {why}", asked.join(" "))),
    };
    let Some(bytes) = units(&shown, "MemoryPeak")
        .into_iter()
        .find_map(|(id, bytes)| (id == unit).then_some(bytes))
    else {
        return Answer::Failed(format!(
            "systemd keeps no peak of {unit}: it has not run since it was loaded, or its \
             memory is not counted"
        ));
    };
    let said = format!(
        "{unit} took {bytes} bytes ({} MiB) at its most, of {most} ({} MiB) it may",
        bytes.div_ceil(MEBIBYTE),
        most / MEBIBYTE
    );
    if bytes <= most {
        Answer::Measured(said)
    } else {
        Answer::Failed(format!(
            "{said}: the image's requirements say less than it takes"
        ))
    }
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

/// Each unit's peak as systemd recorded it in the journal as the unit
/// stopped, in `exported` -- what `journalctl --output=export` says of its
/// unit-resources entries, an entry a paragraph --, in bytes, the largest
/// where the unit stopped more than once: none of an entry that names no
/// system unit or no number.
pub(crate) fn stopped(exported: &str) -> Vec<(String, u64)> {
    let mut peaks = std::collections::BTreeMap::<String, u64>::new();
    for entry in exported.split("\n\n") {
        let field = |name: &str| {
            entry
                .lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
        };
        let (Some(unit), Some(Ok(peak))) = (field("UNIT"), field("MEMORY_PEAK").map(str::parse))
        else {
            continue;
        };
        let kept = peaks.entry(unit.to_owned()).or_insert(peak);
        *kept = (*kept).max(peak);
    }
    peaks.into_iter().collect()
}

/// `peaks`, as systemd keeps them, with each of `stopped` ([`stopped`]):
/// the larger of the two where it says both, after them where only the
/// journal still says it.
fn with_the_stopped(
    mut peaks: Vec<(String, u64)>,
    stopped: Vec<(String, u64)>,
) -> Vec<(String, u64)> {
    for (unit, peak) in stopped {
        match peaks.iter_mut().find(|(kept, _)| *kept == unit) {
            Some((_, kept)) => *kept = (*kept).max(peak),
            None => peaks.push((unit, peak)),
        }
    }
    peaks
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

/// What a control group's `memory.stat`, `stat`, says it holds that the
/// kernel does not count as available (`MemAvailable`): its anonymous and
/// its shared memory, and what the kernel keeps for it but the slabs it
/// may take back -- `anon + shmem + kernel - slab_reclaimable`, in bytes;
/// nothing where one of them is not said. Its cache of files, which the
/// kernel takes back as it needs, is not in it.
pub(crate) fn used(stat: &str) -> Option<u64> {
    let of = |name: &str| {
        stat.lines().find_map(|line| {
            let (key, value) = line.split_once(' ')?;
            (key == name).then(|| value.trim().parse::<u64>().ok())?
        })
    };
    Some(
        of("anon")?
            .saturating_add(of("shmem")?)
            .saturating_add(of("kernel")?)
            .saturating_sub(of("slab_reclaimable")?),
    )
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

/// The lines that say `read`: one for each number, `TESTD memory <kind>
/// <name> <value>`, where the kind is `unit`, `now`, `used`, `arc`,
/// `meminfo`, `slab` or `machine`.
pub(crate) fn said(read: &[(&str, Vec<(String, u64)>)]) -> Vec<String> {
    read.iter()
        .flat_map(|(kind, numbers)| {
            numbers
                .iter()
                .map(move |(name, value)| format!("TESTD memory {kind} {name} {value}"))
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
    /// The command that says this boot's unit-resources entries of the
    /// journal, as `journalctl --output=export` does ([`stopped`]).
    pub(crate) ended: &'a [&'a str],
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
    // systemd's unit-resources entry (`SD_MESSAGE_UNIT_RESOURCES`): what a
    // unit consumed, written as it stops. Its two fields alone are asked,
    // both text, beside the journal's own of each entry.
    ended: &[
        "journalctl",
        "--boot",
        "--output=export",
        "--output-fields=UNIT,MEMORY_PEAK",
        "MESSAGE_ID=ae8f7b866b0347b9af31fe1c80b127c0",
    ],
    arcstats: "/proc/spl/kstat/zfs/arcstats",
    meminfo: "/proc/meminfo",
    slabinfo: "/proc/slabinfo",
    root: "/",
    groups: "/sys/fs/cgroup",
};

/// What `machine` held, a line each: each unit's peak -- a unit's that
/// ended and was unloaded as the journal says it ([`stopped`]) -- and what
/// it holds now, the ARC's counters where ZFS is loaded, the kernel's account and its
/// slab allocator's, the
/// memory the machine was given -- a line `TESTD memory failed` and after a
/// tab why, for what could not be read -- and `TESTD memory done` after the
/// last.
pub(crate) fn told(machine: &Machine<'_>) -> Vec<String> {
    let mut failed = Vec::new();
    let mut printed = |command: &[&str]| match output_within(command, PATIENCE) {
        Ok(ran) if ran.worked => ran.printed,
        Ok(ran) => {
            failed.push(format!("{}: {}", command.join(" "), ran.said.trim()));
            String::new()
        }
        Err(why) => {
            failed.push(format!("{}: {why}", command.join(" ")));
            String::new()
        }
    };
    let shown = printed(machine.showing);
    let ended = printed(machine.ended);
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
    // A unit whose group is gone since systemd said it holds nothing.
    let unavailable: Vec<(String, u64)> = said_of_each(&shown, "ControlGroup")
        .filter(|(_, group)| !group.is_empty())
        .filter_map(|(unit, group)| {
            let stat = read(&format!("{}{group}/memory.stat", machine.groups), true)?;
            Some((unit.to_owned(), used(&stat)?))
        })
        .collect();
    failed
        .into_iter()
        .map(|why| format!("TESTD memory failed\t{why}"))
        .chain(said(&[
            (
                "unit",
                with_the_stopped(units(&shown, "MemoryPeak"), stopped(&ended)),
            ),
            ("now", units(&shown, "MemoryCurrent")),
            ("used", unavailable),
            ("arc", arcstats),
            ("meminfo", kernel),
            ("slab", caches),
            ("machine", given),
        ]))
        .chain(std::iter::once("TESTD memory done".to_owned()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        KIND, Machine, about, arc, meminfo, peak, said, slabs, stopped, told, units, used,
    };
    use crate::answer::Answer;

    /// A stand-in for systemd that says the unit asked of had `bytes` at its
    /// most, as `systemctl show --property=Id,MemoryPeak` does.
    fn showing(bytes: &str) -> [String; 2] {
        ["printf".to_owned(), format!("Id=%s\nMemoryPeak={bytes}\n")]
    }

    #[test]
    fn a_peak_within_the_most_is_measured_and_one_above_it_fails() {
        let shown = showing("1073741824");
        let shown = [shown[0].as_str(), shown[1].as_str()];
        assert_eq!(
            peak(&shown, "k3s.service", "2147483648"),
            Answer::Measured(
                "k3s.service took 1073741824 bytes (1024 MiB) at its most, of 2147483648 \
                 (2048 MiB) it may"
                    .to_owned()
            )
        );
        // The most, to the byte, is within it.
        assert!(matches!(
            peak(&shown, "k3s.service", "1073741824"),
            Answer::Measured(_)
        ));
        let Answer::Failed(why) = peak(&shown, "k3s.service", "1073741823") else {
            panic!("a byte above the most");
        };
        assert!(
            why.ends_with("(1023 MiB) it may: the image's requirements say less than it takes"),
            "{why}"
        );
    }

    #[test]
    fn what_is_no_peak_or_no_unit_is_said_and_never_held() {
        let failed = |showing: &[&str], unit: &str, most: &str| match peak(showing, unit, most) {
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

    #[test]
    fn only_its_kind_with_two_fields_is_answered() {
        assert!(about(KIND, &["k3s.service"]).is_none());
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
    fn a_unit_s_peak_as_it_stopped_is_its_largest_and_none_without_a_unit_or_number() {
        // As journalctl 257 exports unit-resources entries asked for UNIT
        // and MEMORY_PEAK: the journal's own fields beside them, an
        // instance that stopped twice, a user's unit, an entry whose peak
        // is not counted, and a field that only begins like UNIT.
        let exported = "__CURSOR=s=1\n__REALTIME_TIMESTAMP=1\n\
                        UNIT=atomos-update-receive@claim.service\nMEMORY_PEAK=2686976\n\n\
                        __CURSOR=s=2\nUNIT=atomos-update-receive@claim.service\n\
                        MEMORY_PEAK=1048576\n\n\
                        __CURSOR=s=3\nUSER_UNIT=app.scope\nMEMORY_PEAK=9\n\n\
                        __CURSOR=s=4\nUNIT=uncounted.service\n\n\
                        __CURSOR=s=5\nUNIT_RESULT=success\nUNIT=atomos-ingress@lab.service\n\
                        MEMORY_PEAK=2457600\n";
        assert_eq!(
            stopped(exported),
            [
                ("atomos-ingress@lab.service".to_owned(), 2_457_600),
                ("atomos-update-receive@claim.service".to_owned(), 2_686_976),
            ]
        );
        assert_eq!(stopped(""), []);
        assert_eq!(stopped("UNIT=a.service\nMEMORY_PEAK=many\n"), []);
    }

    #[test]
    fn a_group_holds_what_is_not_available_of_it_and_nothing_where_a_field_is_unsaid() {
        // Technique: oracle -- the sum by hand; boundary: each field left
        // out once.
        let stat = "anon 1000\nfile 9999\nkernel 300\nshmem 20\nslab_reclaimable 100\n\
                    slab_unreclaimable 150\n";
        assert_eq!(used(stat), Some(1000 + 20 + 300 - 100));
        for unsaid in ["anon", "shmem", "kernel", "slab_reclaimable"] {
            let without: String = stat
                .lines()
                .filter(|line| !line.starts_with(&format!("{unsaid} ")))
                .flat_map(|line| [line, "\n"])
                .collect();
            assert_eq!(used(&without), None, "{unsaid}");
        }
        assert_eq!(
            used("anon many\nshmem 0\nkernel 0\nslab_reclaimable 0\n"),
            None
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
                ("unit", vec![("unbound.service".to_owned(), 1)]),
                ("arc", Vec::new()),
                ("meminfo", vec![("MemTotal".to_owned(), 2)])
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
        std::fs::write(
            group.join("memory.stat"),
            "anon 4\nfile 8\nkernel 2\nshmem 0\nslab_reclaimable 1\n",
        )
        .expect("written");
        let groups = at("groups");
        let shown = "Id=unbound.service\nMemoryPeak=7\nMemoryCurrent=5\n\
                     ControlGroup=/system.slice/unbound.service\n\n\
                     Id=gone.service\nMemoryPeak=1\nControlGroup=/system.slice/gone.service\n\n\
                     Id=dead.service\nMemoryPeak=[not set]\nControlGroup=\n";
        // What the journal says of units as they stopped: a larger peak of
        // one systemd still keeps, and an instance unloaded since.
        let ended = "UNIT=unbound.service\nMEMORY_PEAK=9\n\n\
                     UNIT=atomos-ingress@lab.service\nMEMORY_PEAK=3\n";
        assert_eq!(
            told(&Machine {
                showing: &["printf", shown],
                ended: &["printf", ended],
                arcstats: &arcstats,
                meminfo: &kernel,
                slabinfo: &slabinfo,
                root: &root,
                groups: &groups,
            }),
            [
                "TESTD memory unit unbound.service 9",
                "TESTD memory unit gone.service 1",
                "TESTD memory unit atomos-ingress@lab.service 3",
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
            ended: &["printf", ended],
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
        assert_eq!(unreadable.len(), 10, "{unreadable:?}");
        // systemd and the journal refusing, no program to ask, no memory
        // said, no ZFS and no account: each said but the ARC, which a
        // machine without a pool has not, and the readout ended all the
        // same.
        let missing = at("missing");
        for (showing, why) in [
            (&["false"][..], "false: "),
            (&["/nonexistent/systemctl"][..], "/nonexistent/systemctl: "),
        ] {
            let said = told(&Machine {
                showing,
                ended: showing,
                arcstats: &missing,
                meminfo: &missing,
                slabinfo: &missing,
                root: &missing,
                groups: &missing,
            });
            assert_eq!(said.len(), 6, "{said:?}");
            // systemd's peaks and the journal's, the memory given, the
            // kernel's account and its slab allocator's.
            let blocks = format!("{missing}/sys/devices/system/memory/block_size_bytes");
            let unread = format!("{missing}: ");
            for (line, why) in said.iter().zip([why, why, &blocks, &unread, &unread]) {
                assert!(
                    line.starts_with(&format!("TESTD memory failed\t{why}")),
                    "{said:?}"
                );
            }
            assert_eq!(said[5], "TESTD memory done");
        }
    }
}
