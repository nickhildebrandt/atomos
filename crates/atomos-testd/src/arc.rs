// SPDX-License-Identifier: Apache-2.0

//! `arc-limits <share>` (docs/boot/testd.md, decision 0054): OpenZFS's
//! adaptive replacement cache took the most `atomos-pools arc` derived for it --
//! `share` per cent of `MemTotal`, in whole bytes -- and holds the least
//! OpenZFS 2.4.5 derives beside that most. Read from the cache's own
//! statistics, `c_max` and `c_min` in `/proc/spl/kstat/zfs/arcstats`, and
//! never from the module's parameter `zfs_arc_max`: OpenZFS ignores a most
//! below its floor of 64 MiB or not below all the memory, says so once in
//! the kernel's log, and keeps its own -- while the parameter's file still
//! shows the number written (`arc.c`, `arc_init` and `arc_tuning_update`).

use std::path::Path;

use crate::answer::{Answer, value};

/// The kind it answers.
pub(crate) const KIND: &str = "arc-limits";

/// Where the kernel says what the machine has.
const MEMINFO: &str = "/proc/meminfo";

/// Where OpenZFS says what its cache holds and may hold.
const ARCSTATS: &str = "/proc/spl/kstat/zfs/arcstats";

/// The least OpenZFS lets the cache's least be: twice its largest block,
/// `2ULL << SPA_MAXBLOCKSHIFT`, 32 MiB (`arc_set_limits`, `arc_init`).
const LEAST_FLOOR: u64 = 32 << 20;

/// `arc-limits` asked with `fields`: none where they are not one share.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    match (kind, fields) {
        (KIND, [share]) => Some(read(share, Path::new(MEMINFO), Path::new(ARCSTATS))),
        _ => None,
    }
}

/// [`limits`] of what the files at `meminfo` and `arcstats` say.
fn read(share: &str, meminfo: &Path, arcstats: &Path) -> Answer {
    limits(
        share,
        &std::fs::read_to_string(meminfo).unwrap_or_default(),
        std::fs::read_to_string(arcstats)
            .map_err(|error| format!("{}: {}", arcstats.display(), atomos_error::said(&error))),
    )
}

/// Whether the cache `arcstats` -- the statistics' text, or why there is
/// none -- says holds the most `share` derives of the memory `meminfo` says,
/// and the least OpenZFS derives beside it; compared, and said with both
/// where it does not.
fn limits(share: &str, meminfo: &str, arcstats: Result<String, String>) -> Answer {
    let Some(share) = share
        .parse::<u64>()
        .ok()
        .filter(|share| (1..=100).contains(share))
    else {
        return Answer::Failed(format!("{share:?} is no share from 1 to 100"));
    };
    // The account read by its one parser (`atomos_syscall_process::meminfo`).
    let memory = match atomos_syscall_process::meminfo::read(meminfo.as_bytes()) {
        Ok(account) => match account.total() {
            Some(memory) => memory,
            None => return Answer::Failed(format!("{MEMINFO} says no MemTotal in kB")),
        },
        Err(error) => {
            return Answer::Failed(format!("{MEMINFO}: {}", atomos_error::said(&error)));
        }
    };
    let most = memory.saturating_mul(share) / 100;
    let least = least_beside(memory, most);
    let statistics = match arcstats {
        Ok(statistics) => statistics,
        Err(why) => return Answer::Failed(why),
    };
    let (Some(found_most), Some(found_least)) = (
        statistic(&statistics, "c_max"),
        statistic(&statistics, "c_min"),
    ) else {
        return Answer::Failed(format!("{ARCSTATS} says no c_max and c_min"));
    };
    let expected = format!("c_min {least} c_max {most}");
    let found = format!("c_min {found_least} c_max {found_most}");
    if (found_most, found_least) == (most, least) {
        // What it held by: the bounds the kernel's statistics said.
        Answer::Ok(value(found))
    } else {
        Answer::compared(
            false,
            format!(
                "the cache holds from {found_least} to {found_most} bytes, not from {least} to {most}"
            ),
            expected,
            found,
        )
    }
}

/// The least OpenZFS 2.4.5 gives the cache of a machine of `memory` bytes
/// whose most it took as `most`: a thirty-second of the memory, at least
/// [`LEAST_FLOOR`] (`arc_set_limits`) -- or, where that is not below the
/// most, half the most, at least the floor again (`arc_init`).
fn least_beside(memory: u64, most: u64) -> u64 {
    let least = (memory / 32).max(LEAST_FLOOR);
    if least >= most {
        (most / 2).max(LEAST_FLOOR)
    } else {
        least
    }
}

/// The value of `name` among OpenZFS's kernel statistics `statistics`: a
/// line of its name, its type and its value, apart by blanks.
fn statistic(statistics: &str, name: &str) -> Option<u64> {
    statistics.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        match (fields.next(), fields.next(), fields.next(), fields.next()) {
            (Some(said), Some(_), Some(value), None) if said == name => value.parse().ok(),
            _ => None,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{KIND, LEAST_FLOOR, about, least_beside, limits, read, statistic};
    use crate::answer::{Answer, value};

    /// `/proc/meminfo` as the kernel writes it, of a machine of 2 GiB less
    /// what its firmware keeps, its first lines.
    const MEMINFO: &str = "MemTotal:        2014412 kB\n\
                           MemFree:         1622932 kB\n\
                           MemAvailable:    1771536 kB\n";

    /// The machine's memory in bytes, as [`MEMINFO`] says it.
    const MEMORY: u64 = 2_014_412 * 1024;

    /// OpenZFS's statistics as `kstat` writes them, around the two read.
    fn arcstats_of(most: u64, least: u64) -> String {
        format!(
            "13 1 0x01 147 39984 3316307203 57393842129\n\
             name                            type data\n\
             hits                            4    1873\n\
             c                               4    {least}\n\
             c_min                           4    {least}\n\
             c_max                           4    {most}\n\
             size                            4    9172384\n"
        )
    }

    #[test]
    fn the_cache_holds_the_share_of_the_memory_and_openzfs_s_least_beside_it() {
        // Oracle: `atomos-pools arc`'s derivation, MemTotal * 1024 * share / 100
        // in whole bytes (crates/atomos-pools-model/src/arc.rs), and OpenZFS 2.4.5's
        // least: a thirty-second of 2014412 KiB, above the floor and below
        // the most.
        let most = MEMORY * 50 / 100;
        let least = MEMORY / 32;
        assert_eq!(
            limits("50", MEMINFO, Ok(arcstats_of(most, least))),
            Answer::Ok(value(format!("c_min {least} c_max {most}")))
        );
    }

    #[test]
    fn a_cache_that_kept_another_most_is_said_with_both() {
        // Technique: the case the claim exists for -- OpenZFS ignored a
        // most below its floor and kept its own, which the parameter's file
        // does not show. Oracle: docs/boot/testd.md's values of the kind.
        let most = MEMORY * 3 / 100;
        let least = least_beside(MEMORY, most);
        let kept = MEMORY - (1 << 30);
        let answer = limits("3", MEMINFO, Ok(arcstats_of(kept, least)));
        assert_eq!(
            answer,
            Answer::compared(
                false,
                format!("the cache holds from {least} to {kept} bytes, not from {least} to {most}"),
                format!("c_min {least} c_max {most}"),
                format!("c_min {least} c_max {kept}"),
            )
        );
        assert!(answer.fails());
        // And another least alone, with the most it should have.
        let most = MEMORY / 2;
        assert!(limits("50", MEMINFO, Ok(arcstats_of(most, LEAST_FLOOR))).fails());
    }

    #[test]
    fn the_least_is_a_thirty_second_of_the_memory_or_half_the_most_never_below_the_floor() {
        // Technique: boundary on each of `arc_set_limits`' and `arc_init`'s
        // rules. Oracle: OpenZFS 2.4.5, module/zfs/arc.c.
        let gib = 1_u64 << 30;
        // A thirty-second of 8 GiB, 256 MiB, below a most of 4 GiB.
        assert_eq!(least_beside(8 * gib, 4 * gib), 256 << 20);
        // Of 512 MiB a thirty-second is 16 MiB: the floor.
        assert_eq!(least_beside(512 << 20, 256 << 20), LEAST_FLOOR);
        // A thirty-second of 8 GiB not below a most of 256 MiB: half the
        // most.
        assert_eq!(least_beside(8 * gib, 256 << 20), 128 << 20);
        // Half a most of 40 MiB is below the floor: the floor.
        assert_eq!(least_beside(8 * gib, 40 << 20), LEAST_FLOOR);
    }

    #[test]
    fn what_is_no_share_no_memory_or_no_statistics_is_said() {
        // Technique: partition of what may be missing, each said apart.
        for share in ["0", "101", "half", ""] {
            assert_eq!(
                limits(share, MEMINFO, Ok(arcstats_of(1, 1))),
                Answer::Failed(format!("{share:?} is no share from 1 to 100")),
            );
        }
        assert_eq!(
            limits("50", "MemFree: 1 kB\n", Ok(arcstats_of(1, 1))),
            Answer::Failed("/proc/meminfo says no MemTotal in kB".to_owned())
        );
        // A file its one parser refuses is said with the parser's reason.
        let unread = atomos_syscall_process::meminfo::read(b"MemTotal 1 kB\n")
            .expect_err("a line without its colon");
        assert_eq!(
            limits("50", "MemTotal 1 kB\n", Ok(arcstats_of(1, 1))),
            Answer::Failed(format!("/proc/meminfo: {}", atomos_error::said(&unread)))
        );
        assert_eq!(
            limits("50", MEMINFO, Err("no ZFS".to_owned())),
            Answer::Failed("no ZFS".to_owned())
        );
        assert_eq!(
            limits("50", MEMINFO, Ok("c_min 4 1\n".to_owned())),
            Answer::Failed("/proc/spl/kstat/zfs/arcstats says no c_max and c_min".to_owned())
        );
    }

    #[test]
    fn a_statistic_is_the_value_of_its_own_line_of_three_fields() {
        // Oracle: the SPL's kstat format, `name type data`.
        let statistics = arcstats_of(7, 3);
        assert_eq!(statistic(&statistics, "c_max"), Some(7));
        assert_eq!(statistic(&statistics, "c_min"), Some(3));
        assert_eq!(statistic(&statistics, "c"), Some(3));
        assert_eq!(statistic("c_max 4 7 more\n", "c_max"), None);
        assert_eq!(statistic("c_max 4 many\n", "c_max"), None);
        assert_eq!(statistic(&statistics, "p"), None);
    }

    #[test]
    fn the_answer_is_of_what_the_kernel_s_files_say() {
        // Technique: the files as the kernel and the SPL give them, and one
        // that is not there -- a machine without ZFS, which never passes.
        let scratch = tempfile::tempdir().expect("a directory");
        let meminfo = scratch.path().join("meminfo");
        let arcstats = scratch.path().join("arcstats");
        std::fs::write(&meminfo, MEMINFO).expect("written");
        std::fs::write(&arcstats, arcstats_of(MEMORY / 2, MEMORY / 32)).expect("written");
        assert_eq!(
            read("50", &meminfo, &arcstats),
            Answer::Ok(value(format!("c_min {} c_max {}", MEMORY / 32, MEMORY / 2)))
        );
        let missing = scratch.path().join("none");
        let Answer::Failed(why) = read("50", &meminfo, &missing) else {
            panic!("no statistics are no cache");
        };
        assert!(
            why.starts_with(&format!("{}: ", missing.display())),
            "{why}"
        );
    }

    #[test]
    fn only_its_kind_with_one_field_is_answered_here() {
        assert_eq!(about("file-equals", &["50"]), None);
        assert_eq!(about(KIND, &["50", "more"]), None);
        assert!(about(KIND, &["50"]).is_some());
    }
}
