// SPDX-License-Identifier: Apache-2.0

//! The oracle groups of the mechanism stage, `ci/oracles.tsv`, read as the
//! stage reads them (`oracle_groups` in `ci/legacy.sh`): the one reader of
//! the list, which C-TESTCODE-4 (§5d rule 33) holds every oracle test to and
//! C-ORACLES-2 holds the pinned environment's groups to.
//!
//! A row is a group: its crate, a tab, the programs its tests need,
//! separated by spaces, a tab, `filter: ` and the filter that names its
//! tests -- a part of their names, as cargo's filter matches -- where it
//! runs some of the crate's oracle tests, then a tab and why. A row of
//! another shape, or with an empty crate, programs, filter or reason, is no
//! group, nor is a row of three columns whose third is a filter, which the
//! mechanism stage would run as a group named by it; an empty line and one
//! that starts with `#` are none at all. The rows are read by the lists'
//! one reader, `atomos_tsv::list`, against the columns the list's header
//! declares ([`COLUMNS`]).

/// The oracle groups of the mechanism stage, from the root.
pub(crate) const ORACLES: &str = "ci/oracles.tsv";

/// The word among a group's programs that names no program: the group's
/// programs are Debian's of the pinned environment, laid out for it and
/// named to its tests in `ATOMOS_ORACLES` (decision 0077).
pub(crate) const PINNED: &str = "pinned";

/// The list's columns, as its header declares them (`# columns:`): read by
/// the lists' one reader, for a group's filter is a column a row may have.
pub(crate) const COLUMNS: [&str; 4] = ["crate", "programs", "[filter:]", "why"];

/// An oracle group, as its row writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Group {
    /// Its row's line, from one.
    pub(crate) line: usize,
    /// Its crate.
    pub(crate) crate_name: String,
    /// The programs its tests need, separated by spaces, among them the
    /// words that name none: [`PINNED`], `network`.
    pub(crate) programs: String,
    /// The filter that names its tests; empty where it runs every oracle
    /// test of its crate that no other group of it names.
    pub(crate) filter: String,
    /// Why: what its programs hold the tests to.
    pub(crate) why: String,
}

impl Group {
    /// Whether its tests are given the pinned environment: its programs
    /// name [`PINNED`].
    pub(crate) fn pinned(&self) -> bool {
        self.programs.split(' ').any(|word| word == PINNED)
    }
}

/// A row of the list that is not blank or a comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Row {
    /// A group.
    Group(Group),
    /// A row that is no group, by its line, from one.
    Malformed(usize),
}

/// Every row of `text`, the list, that is not blank or a comment, in
/// order, each read by the lists' one reader against the list's header.
///
/// # Errors
///
/// [`atomos_tsv::Undeclared`]: the header declares no columns, or others
/// than [`COLUMNS`].
pub(crate) fn rows(text: &str) -> Result<Vec<Row>, atomos_tsv::Undeclared> {
    let declaration = atomos_tsv::list::declaration(text, &COLUMNS)?;
    let (read, misread) = atomos_tsv::list::rows(text, &declaration);
    let mut rows: Vec<Row> = read
        .into_iter()
        .map(|row| {
            let mut named = row.named();
            match (named.next(), named.next(), named.next()) {
                // The filter is the keyed column `filter: <filter>`, which a
                // group of every oracle test of its crate leaves out.
                (Some(crate_name), Some(programs), None) if !row.is_debt() => Row::Group(Group {
                    line: row.line,
                    crate_name: crate_name.to_owned(),
                    programs: programs.to_owned(),
                    filter: row
                        .keyed
                        .first()
                        .and_then(|keyed| keyed.strip_prefix("filter: "))
                        .unwrap_or_default()
                        .to_owned(),
                    why: row.why.clone(),
                }),
                _ => Row::Malformed(row.line),
            }
        })
        .chain(misread.into_iter().map(|(line, _)| Row::Malformed(line)))
        .collect();
    rows.sort_by_key(|row| match row {
        Row::Group(group) => group.line,
        Row::Malformed(line) => *line,
    });
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::{Group, Row, rows};

    /// A group as its row writes it.
    fn group(line: usize, crate_name: &str, programs: &str, filter: &str, why: &str) -> Row {
        Row::Group(Group {
            line,
            crate_name: crate_name.to_owned(),
            programs: programs.to_owned(),
            filter: filter.to_owned(),
            why: why.to_owned(),
        })
    }

    /// Verifies: REQ-CI-42. Technique: partition (a group without a
    /// filter, with one, pinned and not; a comment, a blank line; too few
    /// and too many columns, an empty filter, a third column that is no
    /// filter, an empty crate, a filter without its reason, a debt's
    /// column). Oracle: specification -- the mechanism stage's reading of
    /// the list (`oracle_groups` in `ci/legacy.sh`).
    #[test]
    fn each_row_is_read_as_the_mechanism_stage_reads_it() {
        let text = "# The groups.\n# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n\n\
                    atomos-a\tmsgfmt\twhy a\n\
                    atomos-b\tpinned /usr/bin/zdump unshare\tfilter: the_zone_\twhy b\n\
                    atomos-c\tmsgfmt\n\
                    atomos-c\tmsgfmt\tfilter: \twhy\n\
                    atomos-c\tmsgfmt\tthe_zone_\twhy\n\
                    \tmsgfmt\twhy\n\
                    atomos-d\tmsgfmt\tfilter: x\twhy\tmore\n\
                    atomos-d\tmsgfmt\tfilter: x\n\
                    atomos-e\tmsgfmt\tuntil: 2027-01-01\twhy\n";
        assert_eq!(
            rows(text).expect("declared"),
            vec![
                group(5, "atomos-a", "msgfmt", "", "why a"),
                group(
                    6,
                    "atomos-b",
                    "pinned /usr/bin/zdump unshare",
                    "the_zone_",
                    "why b"
                ),
                Row::Malformed(7),
                Row::Malformed(8),
                Row::Malformed(9),
                Row::Malformed(10),
                Row::Malformed(11),
                Row::Malformed(12),
                Row::Malformed(13),
            ]
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (no header, a header of
    /// other columns). Oracle: specification -- a list is read only by the
    /// columns its header declares.
    #[test]
    fn a_list_without_its_columns_declared_is_read_by_none() {
        for text in [
            "atomos-a\tmsgfmt\twhy\n",
            "# kind: data\n# columns:\tcrate\tprograms\twhy\natomos-a\tmsgfmt\twhy\n",
        ] {
            assert!(rows(text).is_err(), "{text}");
        }
    }

    /// Verifies: REQ-CI-42. Technique: partition (the word alone, among
    /// others, as a part of a path, as a part of another word, absent).
    /// Oracle: specification -- `oracle_group_resolved` in `ci/legacy.sh`,
    /// which matches ` pinned ` among the words.
    #[test]
    fn a_group_is_pinned_where_its_programs_name_the_word() {
        for (programs, pinned) in [
            ("pinned", true),
            ("pinned /usr/bin/sh unshare", true),
            ("unshare pinned", true),
            ("/usr/share/pinned/x", false),
            ("unpinned sh", false),
            ("pinnedsh", false),
            ("sh unshare", false),
        ] {
            let group = Group {
                line: 1,
                crate_name: "atomos-a".to_owned(),
                programs: programs.to_owned(),
                filter: String::new(),
                why: "why".to_owned(),
            };
            assert_eq!(group.pinned(), pinned, "{programs}");
        }
    }
}
