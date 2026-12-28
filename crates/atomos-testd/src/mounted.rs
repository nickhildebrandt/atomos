// SPDX-License-Identifier: Apache-2.0

//! `mount-option` (docs/boot/testd.md): the file system mounted at a place,
//! of a kind, has an option among its own options -- its superblock's, as
//! the kernel's mount table shows them, read by the one parser of the table
//! (`atomos_mounts`). The mount seen at the place is asked, the last the
//! table names there: never a line of the table that merely names the
//! word, a volume's place or label among them. The desktop's control group
//! hierarchy, favouring dynamic modifications (rule R22.51), is asked so.

use std::path::Path;

use atomos_error::said;
use atomos_mounts::Mount;

use crate::answer::{Answer, value};

/// The kind of the claim it answers.
pub(crate) const KIND: &str = "mount-option";

/// `mount-option` asked with `fields`: none where they are not a place, a
/// file system's type and an option.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    match (kind, fields) {
        (KIND, [point, kind, option]) => {
            Some(answered(atomos_mounts::table(), point, kind, option))
        }
        _ => None,
    }
}

/// The answer the mount table as it was read gives: why it was not read,
/// where it was not.
fn answered(
    table: Result<Vec<Mount>, atomos_mounts::Error>,
    point: &str,
    kind: &str,
    option: &str,
) -> Answer {
    match table {
        Ok(table) => judged(&table, point, kind, option),
        Err(error) => Answer::Failed(said(&error)),
    }
}

/// Whether the file system of `kind` seen at `point` in `table` has
/// `option` among its own options, the word whole: where it has, said
/// with the options it was found to have.
fn judged(table: &[Mount], point: &str, kind: &str, option: &str) -> Answer {
    match atomos_mounts::file_system_options(table, Path::new(point), kind) {
        None => Answer::Failed(format!("no {kind} file system is seen at {point}")),
        Some(options) if options.iter().any(|own| own == option) => {
            Answer::Ok(value(options.join(",")))
        }
        Some(options) => Answer::Failed(format!(
            "the {kind} file system at {point} has {} and not {option}",
            options.join(",")
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::{KIND, about, answered, judged};
    use crate::answer::{Answer, value};

    /// A machine's table: the hierarchy, and a stick whose place and label
    /// name the option.
    const TABLE: &[u8] = b"29 22 0:26 / /sys/fs/cgroup rw,nosuid shared:4 - cgroup2 cgroup2 \
                           rw,nsdelegate,favordynmods,memory_recursiveprot\n\
                           40 22 8:17 / /media/ada/favordynmods rw - vfat favordynmods rw\n";

    fn table(written: &[u8]) -> Vec<atomos_mounts::Mount> {
        atomos_mounts::read(written).expect("a table")
    }

    #[test]
    fn the_option_of_the_file_system_seen_at_the_place_holds() {
        assert_eq!(
            judged(&table(TABLE), "/sys/fs/cgroup", "cgroup2", "favordynmods"),
            Answer::Ok(value("rw,nsdelegate,favordynmods,memory_recursiveprot"))
        );
    }

    #[test]
    fn a_hierarchy_without_the_option_fails_however_the_table_names_it_elsewhere() {
        let without = b"29 22 0:26 / /sys/fs/cgroup rw shared:4 - cgroup2 cgroup2 \
                        rw,nsdelegate,memory_recursiveprot\n\
                        40 22 8:17 / /media/ada/,favordynmods rw - vfat ,favordynmods \
                        rw,favordynmods\n";
        assert_eq!(
            judged(&table(without), "/sys/fs/cgroup", "cgroup2", "favordynmods"),
            Answer::Failed(
                "the cgroup2 file system at /sys/fs/cgroup has \
                 rw,nsdelegate,memory_recursiveprot and not favordynmods"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_word_is_matched_whole() {
        assert_eq!(
            judged(&table(TABLE), "/sys/fs/cgroup", "cgroup2", "favordyn"),
            Answer::Failed(
                "the cgroup2 file system at /sys/fs/cgroup has \
                 rw,nsdelegate,favordynmods,memory_recursiveprot and not favordyn"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_place_where_nothing_of_the_kind_is_seen_fails() {
        assert_eq!(
            judged(
                &table(TABLE),
                "/media/ada/favordynmods",
                "cgroup2",
                "favordynmods"
            ),
            Answer::Failed("no cgroup2 file system is seen at /media/ada/favordynmods".to_owned())
        );
    }

    #[test]
    fn a_table_that_cannot_be_read_says_why() {
        let nowhere = std::path::Path::new("/atomos-nowhere/mountinfo");
        let why =
            atomos_error::said(&atomos_mounts::table_at(nowhere).expect_err("no table there"));
        assert!(
            why.starts_with("/atomos-nowhere/mountinfo cannot be read"),
            "{why}"
        );
        assert_eq!(
            answered(
                atomos_mounts::table_at(nowhere),
                "/sys/fs/cgroup",
                "cgroup2",
                "favordynmods"
            ),
            Answer::Failed(why)
        );
    }

    #[test]
    fn the_machine_s_own_table_is_asked_and_other_kinds_left_to_others() {
        assert_eq!(
            about(KIND, &["/atomos-nowhere", "cgroup2", "favordynmods"]),
            Some(Answer::Failed(
                "no cgroup2 file system is seen at /atomos-nowhere".to_owned()
            ))
        );
        assert_eq!(about(KIND, &["/sys/fs/cgroup", "cgroup2"]), None);
        assert_eq!(about("file-contains", &["/a", "b", "c"]), None);
    }
}
