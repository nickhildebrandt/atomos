// SPDX-License-Identifier: Apache-2.0

//! `arc-limits <share>` (docs/boot/testd.md, decision 0054): OpenZFS's
//! adaptive replacement cache took the most `atomos-pools arc` derived for it --
//! `share` per cent of the memory left once what the machine runs has its
//! share, by decision 0152's one rule (`atomos_layer_memory::cache_most`) of
//! `MemTotal` and of what the image carries of the machine's own and of its
//! other slices (`atomos_init_interface::layers`) -- and holds the least
//! OpenZFS 2.4.5 derives beside that most. Read from the cache's own
//! statistics, `c_max` and `c_min` in `/proc/spl/kstat/zfs/arcstats`, and
//! never from the module's parameter `zfs_arc_max`: OpenZFS ignores a most
//! below its floor of 64 MiB or not below all the memory, says so once in
//! the kernel's log, and keeps its own -- while the parameter's file still
//! shows the number written (`arc.c`, `arc_init` and `arc_tuning_update`).

use std::path::Path;

use atomos_layer_memory::{CACHE_FLOOR_LEAST, CACHE_FLOOR_PARTS, Own};

use crate::answer::{Answer, value};

/// The kind it answers.
pub(crate) const KIND: &str = "arc-limits";

/// Where the kernel says what the machine has.
const MEMINFO: &str = "/proc/meminfo";

/// Where OpenZFS says what its cache holds and may hold.
const ARCSTATS: &str = "/proc/spl/kstat/zfs/arcstats";

/// The image's root, under which it carries what the machine holds of its
/// own and what its other slices keep.
const ROOT: &str = "/";

/// `arc-limits` asked with `fields`: none where they are not one share.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    match (kind, fields) {
        (KIND, [share]) => Some(read(
            share,
            Path::new(MEMINFO),
            Path::new(ARCSTATS),
            Path::new(ROOT),
        )),
        _ => None,
    }
}

/// [`limits`] of what the files at `meminfo` and `arcstats` say, beside what
/// the image under `root` carries of the machine's own and of its other
/// slices ([`beside`]).
fn read(share: &str, meminfo: &Path, arcstats: &Path, root: &Path) -> Answer {
    limits(
        share,
        &std::fs::read_to_string(meminfo).unwrap_or_default(),
        std::fs::read_to_string(arcstats)
            .map_err(|error| format!("{}: {}", arcstats.display(), atomos_error::said(&error))),
        beside(root),
    )
}

/// What the image under `root` carries of what its other slices keep and
/// of what the machine holds of its own, as `atomos-pools arc` reads them,
/// or why it could not be read.
fn beside(root: &Path) -> Result<(u8, Own), String> {
    let own = atomos_init_interface::layers::own(root).map_err(|error| {
        format!(
            "what the machine holds of its own: {}",
            atomos_error::said(&error)
        )
    })?;
    let kept = atomos_init_interface::layers::kept(root).map_err(|error| {
        format!(
            "what the slices beside the base and the workload keep: {}",
            atomos_error::said(&error)
        )
    })?;
    Ok((kept, own))
}

/// Whether the cache `arcstats` -- the statistics' text, or why there is
/// none -- says holds the most `share` derives of the memory `meminfo` says
/// beside what the machine keeps and holds of its own (`beside`, or why it
/// is not known), and the least OpenZFS derives beside it; compared, and
/// said with both where it does not.
fn limits(
    share: &str,
    meminfo: &str,
    arcstats: Result<String, String>,
    beside: Result<(u8, Own), String>,
) -> Answer {
    let Some(share) = share
        .parse::<u8>()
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
    let (kept, own) = match beside {
        Ok(beside) => beside,
        Err(why) => return Answer::Failed(why),
    };
    let most = atomos_layer_memory::cache_most(memory, kept, own.within(memory), share);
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
/// [`CACHE_FLOOR_LEAST`] (`arc_set_limits`) -- or, where that is not below
/// the most, half the most, at least the floor again (`arc_init`).
fn least_beside(memory: u64, most: u64) -> u64 {
    let least = (memory / CACHE_FLOOR_PARTS).max(CACHE_FLOOR_LEAST);
    if least >= most {
        (most / 2).max(CACHE_FLOOR_LEAST)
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
    use atomos_layer_memory::{CACHE_FLOOR_LEAST as LEAST_FLOOR, Own};

    use super::{KIND, about, least_beside, limits, read, statistic};
    use crate::answer::{Answer, value};

    /// What the image carries of a machine that holds nothing of its own and
    /// keeps no slice beside the base and the workload.
    fn nothing_beside() -> (u8, Own) {
        (
            0,
            Own {
                held: 0,
                kept: Vec::new(),
                above: (u64::MAX, 0),
                before: (0, 0, 0),
            },
        )
    }

    /// Half of what the floor and the room leave of [`MEMORY`], by hand in
    /// Python: they keep 773,534,208 bytes and leave 1,289,223,680.
    const HALF_LEFT: u64 = 644_611_840;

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

    /// Verifies: REQ-STORAGE-156. Technique: example. Oracle: the share of
    /// the memory left once what the machine runs has its share, worked out
    /// by hand ([`HALF_LEFT`]), and OpenZFS 2.4.5's least: a thirty-second
    /// of 2014412 KiB, above the floor and below the most.
    #[test]
    fn the_cache_holds_the_share_of_the_memory_left_and_openzfs_s_least_beside_it() {
        let least = MEMORY / 32;
        assert_eq!(
            limits(
                "50",
                MEMINFO,
                Ok(arcstats_of(HALF_LEFT, least)),
                Ok(nothing_beside())
            ),
            Answer::Ok(value(format!("c_min {least} c_max {HALF_LEFT}")))
        );
        // Half of all the memory, as the share was taken before
        // measurement 0609, is another most.
        assert!(
            limits(
                "50",
                MEMINFO,
                Ok(arcstats_of(MEMORY / 2, least)),
                Ok(nothing_beside())
            )
            .fails()
        );
    }

    #[test]
    fn a_cache_that_kept_another_most_is_said_with_both() {
        // Technique: the case the claim exists for -- OpenZFS ignored a
        // most below its floor and kept its own, which the parameter's file
        // does not show. Oracle: docs/boot/testd.md's values of the kind.
        // Three per cent of what is left is below OpenZFS's least most, 64
        // MiB, which is the most written.
        let most = 64 << 20;
        let least = least_beside(MEMORY, most);
        let kept = MEMORY - (1 << 30);
        let answer = limits(
            "3",
            MEMINFO,
            Ok(arcstats_of(kept, least)),
            Ok(nothing_beside()),
        );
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
        assert!(
            limits(
                "50",
                MEMINFO,
                Ok(arcstats_of(HALF_LEFT, LEAST_FLOOR)),
                Ok(nothing_beside())
            )
            .fails()
        );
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
                limits(share, MEMINFO, Ok(arcstats_of(1, 1)), Ok(nothing_beside())),
                Answer::Failed(format!("{share:?} is no share from 1 to 100")),
            );
        }
        assert_eq!(
            limits(
                "50",
                "MemFree: 1 kB\n",
                Ok(arcstats_of(1, 1)),
                Ok(nothing_beside())
            ),
            Answer::Failed("/proc/meminfo says no MemTotal in kB".to_owned())
        );
        // A file its one parser refuses is said with the parser's reason.
        let unread = atomos_syscall_process::meminfo::read(b"MemTotal 1 kB\n")
            .expect_err("a line without its colon");
        assert_eq!(
            limits(
                "50",
                "MemTotal 1 kB\n",
                Ok(arcstats_of(1, 1)),
                Ok(nothing_beside())
            ),
            Answer::Failed(format!("/proc/meminfo: {}", atomos_error::said(&unread)))
        );
        assert_eq!(
            limits(
                "50",
                MEMINFO,
                Err("no ZFS".to_owned()),
                Ok(nothing_beside())
            ),
            Answer::Failed("no ZFS".to_owned())
        );
        assert_eq!(
            limits(
                "50",
                MEMINFO,
                Ok("c_min 4 1\n".to_owned()),
                Ok(nothing_beside())
            ),
            Answer::Failed("/proc/spl/kstat/zfs/arcstats says no c_max and c_min".to_owned())
        );
        // Nothing known of what the machine keeps beside: said, as it is.
        assert_eq!(
            limits(
                "50",
                MEMINFO,
                Ok(arcstats_of(1, 1)),
                Err("what the machine holds of its own: none".to_owned())
            ),
            Answer::Failed("what the machine holds of its own: none".to_owned())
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
        std::fs::write(&arcstats, arcstats_of(HALF_LEFT, MEMORY / 32)).expect("written");
        // The image's root: what the machine holds of its own, nothing, and
        // no slice beside the base and the workload.
        let root = scratch.path().join("root");
        let own = root.join(atomos_init_interface::layers::OWN_MEMORY_TEXT);
        std::fs::create_dir_all(own.parent().expect("a directory")).expect("made");
        let unowned = read("50", &meminfo, &arcstats, &root);
        let Answer::Failed(why) = &unowned else {
            panic!("nothing known of the machine's own is no most: {unowned:?}");
        };
        assert!(
            why.starts_with("what the machine holds of its own: "),
            "{why}"
        );
        std::fs::write(&own, "held 0\nabove 0 0\nbefore 0 0 0\n").expect("written");
        assert_eq!(
            read("50", &meminfo, &arcstats, &root),
            Answer::Ok(value(format!("c_min {} c_max {HALF_LEFT}", MEMORY / 32)))
        );
        let kept = root
            .join(atomos_init_interface::layers::UNITS)
            .join("user.slice.d");
        std::fs::create_dir_all(&kept).expect("made");
        std::fs::write(kept.join("50-memory.conf"), "[Slice]\nMemoryLow=half\n").expect("written");
        let Answer::Failed(why) = read("50", &meminfo, &arcstats, &root) else {
            panic!("what the slices keep, unread, is no most");
        };
        assert!(
            why.starts_with("what the slices beside the base and the workload keep: "),
            "{why}"
        );
        std::fs::remove_file(kept.join("50-memory.conf")).expect("removed");
        let missing = scratch.path().join("none");
        let Answer::Failed(why) = read("50", &meminfo, &missing, &root) else {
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
