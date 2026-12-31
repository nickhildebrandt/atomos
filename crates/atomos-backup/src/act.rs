// SPDX-License-Identifier: Apache-2.0

//! The acts the program does, each read from its argument vector as the
//! unit that runs it writes it.

use atomos_zfs_model::names::Dataset;

/// What a check checks: what a person's fetch received, or what the pool's
/// restore order's did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Asked {
    /// What a fetch a person started received (`asked`): judged and said,
    /// nothing marked.
    Asked,
    /// What the fetch of the pool's restore order received (`ordered`):
    /// judged, and what is whole marked for the order.
    Ordered,
}

/// An act of the program's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Act {
    /// `check <pool> asked|ordered`.
    Check {
        /// The pool.
        pool: String,
        /// What is checked.
        asked: Asked,
    },
    /// `mark <pool>`.
    Mark {
        /// The pool.
        pool: String,
    },
    /// `moment <pool> <snapshot>`.
    Moment {
        /// The pool.
        pool: String,
        /// The name the pool's snapshots are about to be taken under,
        /// `atomos-<moment>`.
        snapshot: String,
    },
}

impl Act {
    /// The act `arguments` ask for.
    ///
    /// # Errors
    ///
    /// What about them asks for no act, said as the journal says it.
    pub(crate) fn of(arguments: &[String]) -> Result<Self, String> {
        let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let act = match words.as_slice() {
            ["check", pool, "asked"] => Self::Check {
                pool: pooled(pool)?,
                asked: Asked::Asked,
            },
            ["check", pool, "ordered"] => Self::Check {
                pool: pooled(pool)?,
                asked: Asked::Ordered,
            },
            ["mark", pool] => Self::Mark {
                pool: pooled(pool)?,
            },
            ["moment", pool, snapshot] => Self::Moment {
                pool: pooled(pool)?,
                snapshot: moment(snapshot)?,
            },
            _ => {
                return Err(format!(
                    "{:?} asks for no act: `check <pool> asked`, `check <pool> ordered`, \
                     `mark <pool>` or `moment <pool> <snapshot>`",
                    words.join(" ")
                ));
            }
        };
        Ok(act)
    }
}

/// `word`, a pool's name: a dataset's name ZFS takes, of one part.
fn pooled(word: &str) -> Result<String, String> {
    match Dataset::new(word) {
        Ok(_) if !word.contains('/') => Ok(word.to_owned()),
        _ => Err(format!("{word:?} is no pool's name")),
    }
}

/// `word`, the name of a moment's snapshots: `atomos-` and the moment,
/// digits, `T` and `Z` alone.
fn moment(word: &str) -> Result<String, String> {
    match word.strip_prefix(atomos_backup_moment::SNAPSHOT_PREFIX) {
        Some(moment)
            if !moment.is_empty()
                && moment
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == 'T' || c == 'Z') =>
        {
            Ok(word.to_owned())
        }
        _ => Err(format!("{word:?} is no moment's snapshot")),
    }
}

#[cfg(test)]
mod tests {
    use super::{Act, Asked};

    fn of(words: &[&str]) -> Result<Act, String> {
        Act::of(
            &words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>(),
        )
    }

    /// Partition: each act the units write. Oracle: the units' argument
    /// vectors (crates/atomos-modules/src/backup/mod.rs).
    #[test]
    fn each_act_a_unit_writes_is_read() {
        assert_eq!(
            of(&["check", "data", "asked"]),
            Ok(Act::Check {
                pool: "data".to_owned(),
                asked: Asked::Asked
            })
        );
        assert_eq!(
            of(&["check", "data", "ordered"]),
            Ok(Act::Check {
                pool: "data".to_owned(),
                asked: Asked::Ordered
            })
        );
        assert_eq!(
            of(&["mark", "data"]),
            Ok(Act::Mark {
                pool: "data".to_owned()
            })
        );
        assert_eq!(
            of(&["moment", "data", "atomos-20261229T030000Z"]),
            Ok(Act::Moment {
                pool: "data".to_owned(),
                snapshot: "atomos-20261229T030000Z".to_owned()
            })
        );
    }

    /// Partition: no act, too few or too many words, a pool of two parts,
    /// none, or a snapshot's, and a moment of none or other characters. Oracle: the acts' grammar above.
    #[test]
    fn what_asks_for_no_act_is_refused_saying_what_it_was() {
        for words in [
            &[][..],
            &["check", "data"],
            &["check", "data", "newest"],
            &["mark"],
            &["mark", "data", "more"],
            &["thin", "data"],
        ] {
            let why = of(words).expect_err("no act");
            assert!(why.contains("asks for no act"), "{why}");
        }
        for pool in ["data/srv", "", "da@ta"] {
            assert_eq!(
                of(&["mark", pool]),
                Err(format!("{pool:?} is no pool's name"))
            );
        }
        for snapshot in ["atomos-", "hand", "atomos-2026/12", "atomos-2026 12"] {
            assert_eq!(
                of(&["moment", "data", snapshot]),
                Err(format!("{snapshot:?} is no moment's snapshot"))
            );
        }
    }
}
