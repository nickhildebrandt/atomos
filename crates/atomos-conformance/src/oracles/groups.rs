// SPDX-License-Identifier: Apache-2.0

//! The oracle groups of the mechanism stage, `ci/oracles.tsv`, read as the
//! stage reads them (`oracle_groups` in `ci/legacy.sh`): the one reader of
//! the list, which C-TESTCODE-4 (§5d rule 33) holds every oracle test to,
//! C-ORACLES-2 holds the pinned environment's groups to, and the CI
//! driver's preflight traces each group's needs by ([`Need`];
//! `atomos_ci::oracle_tools`).
//!
//! A row is a group: its crate, a tab, the programs its tests need,
//! separated by spaces, a tab, `filter: ` and the filter that names its
//! tests -- a part of their names, as cargo's filter matches -- where it
//! runs some of the crate's oracle tests, then a tab and why. A row of
//! another shape, or with an empty crate, programs, filter or reason, is no
//! group, nor is a row of three columns whose third is a filter, which the
//! mechanism stage would run as a group named by it; an empty line and one
//! that starts with `#` are none at all.
//!
//! What a group needs is a word of its programs: a program, by its name
//! along `PATH` or by its whole path; `file=<path>`, a file a test reads;
//! `python3/<module>`, a module of Python's; and two words that name no
//! program: [`PINNED`], and `network`, the crate's tests over the internet.

/// The oracle groups of the mechanism stage, from the root.
pub const ORACLES: &str = "ci/oracles.tsv";

/// The word among a group's programs that names no program: the group's
/// programs are Debian's of the pinned environment, laid out for it and
/// named to its tests in `ATOMOS_ORACLES` (decision 0077).
pub const PINNED: &str = "pinned";

/// An oracle group, as its row writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Group<'a> {
    /// Its row's line, from one.
    pub line: usize,
    /// Its crate.
    pub crate_name: &'a str,
    /// The programs its tests need, separated by spaces, among them the
    /// words that name none: [`PINNED`], `network`.
    pub programs: &'a str,
    /// The filter that names its tests; empty where it runs every oracle
    /// test of its crate that no other group of it names.
    pub filter: &'a str,
    /// Why: what its programs hold the tests to.
    pub why: &'a str,
}

impl<'a> Group<'a> {
    /// Whether its tests are given the pinned environment: its programs
    /// name [`PINNED`].
    #[must_use]
    pub fn pinned(&self) -> bool {
        self.programs.split(' ').any(|word| word == PINNED)
    }

    /// What its tests need, a need a word of its programs, in their order.
    #[must_use]
    pub fn needs(&self) -> Vec<Need<'a>> {
        self.programs.split_whitespace().map(Need::of).collect()
    }
}

/// What an oracle group's tests need, one word of its programs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need<'a> {
    /// A program: its name, found along `PATH`, or its whole path.
    Program(&'a str),
    /// A file a test reads, no program: `file=<path>`.
    File(&'a str),
    /// A module of Python's, which `python3` imports: `python3/<module>`.
    Module(&'a str),
    /// [`PINNED`]: the group's programs are looked for first among
    /// Debian's packages `ci/oracles/packages.lock` pins, laid out for it.
    Pinned,
    /// `network`: the group's tests reach the internet, built with the
    /// crate's `network` feature.
    Network,
}

impl<'a> Need<'a> {
    /// The need the word `word` of a group's programs writes.
    #[must_use]
    pub fn of(word: &'a str) -> Self {
        match word {
            PINNED => Self::Pinned,
            "network" => Self::Network,
            _ => word
                .strip_prefix("file=")
                .map(Self::File)
                .or_else(|| word.strip_prefix("python3/").map(Self::Module))
                .unwrap_or(Self::Program(word)),
        }
    }
}

/// A row of the list that is not blank or a comment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Row<'a> {
    /// A group.
    Group(Group<'a>),
    /// A row that is no group, by its line, from one.
    Malformed(usize),
}

/// Every row of `text`, the list, that is not blank or a comment, in order.
pub fn rows(text: &str) -> impl Iterator<Item = Row<'_>> {
    text.lines()
        .enumerate()
        .filter(|(_, row)| !row.is_empty() && !row.starts_with('#'))
        .map(|(index, row)| {
            let line = index + 1;
            let columns: Vec<&str> = row.split('\t').collect();
            // The filter is the keyed column `filter: <filter>`, which a
            // group of every oracle test of its crate leaves out.
            let read = match columns.as_slice() {
                [crate_name, programs, why] if !why.starts_with("filter: ") => {
                    Some((*crate_name, *programs, "", *why))
                }
                [crate_name, programs, filter, why] => filter
                    .strip_prefix("filter: ")
                    .filter(|filter| !filter.is_empty())
                    .map(|filter| (*crate_name, *programs, filter, *why)),
                _ => None,
            };
            match read {
                Some((crate_name, programs, filter, why))
                    if !crate_name.is_empty() && !programs.is_empty() && !why.is_empty() =>
                {
                    Row::Group(Group {
                        line,
                        crate_name,
                        programs,
                        filter,
                        why,
                    })
                }
                _ => Row::Malformed(line),
            }
        })
}

#[cfg(test)]
mod tests {
    use super::{Group, Need, Row, rows};

    /// Verifies: REQ-CI-42. Technique: partition (a group without a
    /// filter, with one, pinned and not; a comment, a blank line; too few
    /// and too many columns, an empty filter, a third column that is no
    /// filter, an empty crate, a filter without its reason). Oracle:
    /// specification -- the mechanism stage's reading of the list
    /// (`oracle_groups` in `ci/legacy.sh`).
    #[test]
    fn each_row_is_read_as_the_mechanism_stage_reads_it() {
        let text = "# The groups.\n\natomos-a\tmsgfmt\twhy a\n\
                    atomos-b\tpinned /usr/bin/zdump unshare\tfilter: the_zone_\twhy b\n\
                    atomos-c\tmsgfmt\n\
                    atomos-c\tmsgfmt\tfilter: \twhy\n\
                    atomos-c\tmsgfmt\tthe_zone_\twhy\n\
                    \tmsgfmt\twhy\n\
                    atomos-d\tmsgfmt\tfilter: x\twhy\tmore\n\
                    atomos-d\tmsgfmt\tfilter: x\n";
        let read: Vec<Row<'_>> = rows(text).collect();
        assert_eq!(
            read,
            vec![
                Row::Group(Group {
                    line: 3,
                    crate_name: "atomos-a",
                    programs: "msgfmt",
                    filter: "",
                    why: "why a",
                }),
                Row::Group(Group {
                    line: 4,
                    crate_name: "atomos-b",
                    programs: "pinned /usr/bin/zdump unshare",
                    filter: "the_zone_",
                    why: "why b",
                }),
                Row::Malformed(5),
                Row::Malformed(6),
                Row::Malformed(7),
                Row::Malformed(8),
                Row::Malformed(9),
                Row::Malformed(10),
            ]
        );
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
                crate_name: "atomos-a",
                programs,
                filter: "",
                why: "why",
            };
            assert_eq!(group.pinned(), pinned, "{programs}");
        }
    }

    /// Verifies: REQ-CI-787. Technique: partition (each kind of need: a
    /// program by its name and by its path, a file, a module of Python's,
    /// the pinned environment, the network). Oracle: specification -- the
    /// list's header, as the driver's preflight traces each need.
    #[test]
    fn each_word_of_a_group_s_programs_is_the_need_it_names() {
        let row =
            "atomos-a\tpinned unshare /usr/bin/zdump file=/etc/x python3/jinja2 network\twhy\n";
        let read: Vec<Row<'_>> = rows(row).collect();
        let [Row::Group(group)] = read.as_slice() else {
            panic!("one group: {read:?}");
        };
        assert_eq!(
            group.needs(),
            [
                Need::Pinned,
                Need::Program("unshare"),
                Need::Program("/usr/bin/zdump"),
                Need::File("/etc/x"),
                Need::Module("jinja2"),
                Need::Network,
            ]
        );
    }
}
