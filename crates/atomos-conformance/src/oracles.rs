// SPDX-License-Identifier: Apache-2.0

//! The oracle groups of the mechanism stage, `ci/oracles.tsv`, read a row
//! at a time: the one reader of the list's rows in Rust, by which the lint
//! stage's rule of §5d rule 33 (`testing::gates`) holds every oracle test
//! to a group, and the CI driver's preflight holds every program a group
//! runs to the package that brings it (`atomos_ci::oracle_tools`).
//!
//! A row is `<crate>`, a tab, what its tests need -- separated by spaces
//! -- a tab, `filter: ` and the filter where the group runs some of the
//! crate's oracle tests, a tab, and why. What a group needs is a program,
//! by its name along `PATH` or by its whole path; `file=<path>`, a file a
//! test reads; `python3/<module>`, a module of Python's; and two words that
//! name no program: `pinned`, the programs of Debian's packages
//! `ci/oracles/packages.lock` pins laid out for the group (decision 0077),
//! and `network`, the crate's tests over the internet.

/// The list, from the repository's root.
pub const LIST: &str = "ci/oracles.tsv";

/// What an oracle group's tests need, one word of its second column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need<'a> {
    /// A program: its name, found along `PATH`, or its whole path.
    Program(&'a str),
    /// A file a test reads, no program: `file=<path>`.
    File(&'a str),
    /// A module of Python's, which `python3` imports: `python3/<module>`.
    Module(&'a str),
    /// `pinned`: the group's programs are looked for first among Debian's
    /// packages `ci/oracles/packages.lock` pins, laid out for it.
    Pinned,
    /// `network`: the group's tests reach the internet, built with the
    /// crate's `network` feature.
    Network,
}

impl<'a> Need<'a> {
    /// The need a word of the list writes.
    #[must_use]
    pub fn of(word: &'a str) -> Self {
        match word {
            "pinned" => Self::Pinned,
            "network" => Self::Network,
            _ => word
                .strip_prefix("file=")
                .map(Self::File)
                .or_else(|| word.strip_prefix("python3/").map(Self::Module))
                .unwrap_or(Self::Program(word)),
        }
    }
}

/// An oracle group: a row of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group<'a> {
    /// The crate whose oracle tests it runs.
    pub crate_name: &'a str,
    /// What its tests need, in the row's order.
    pub needs: Vec<Need<'a>>,
    /// The filter that names its tests; empty where it runs every oracle
    /// test of its crate no other group of it names.
    pub filter: &'a str,
    /// Why: what its programs hold the tests to.
    pub why: &'a str,
}

impl Group<'_> {
    /// Whether its programs are looked for among the pinned packages
    /// first (`pinned`).
    #[must_use]
    pub fn pinned(&self) -> bool {
        self.needs.contains(&Need::Pinned)
    }
}

/// The group `row` writes; none for a row out of the form: not three or
/// four columns, a column empty, or a third of four that is no `filter: `
/// with a filter. A comment or an empty line is no row: the caller passes
/// them by.
#[must_use]
pub fn group(row: &str) -> Option<Group<'_>> {
    let columns: Vec<&str> = row.split('\t').collect();
    // The filter is the keyed column `filter: <filter>`, which a group of
    // every oracle test of its crate leaves out.
    let (crate_name, programs, filter, why) = match columns.as_slice() {
        [crate_name, programs, why] => (*crate_name, *programs, "", *why),
        [crate_name, programs, filter, why] => {
            let filter = filter
                .strip_prefix("filter: ")
                .filter(|filter| !filter.is_empty())?;
            (*crate_name, *programs, filter, *why)
        }
        _ => return None,
    };
    let needs: Vec<Need<'_>> = programs.split_whitespace().map(Need::of).collect();
    (!crate_name.is_empty() && !needs.is_empty() && !why.is_empty()).then_some(Group {
        crate_name,
        needs,
        filter,
        why,
    })
}

#[cfg(test)]
mod tests {
    use super::{Group, Need, group};

    /// Verifies: REQ-CI-787. Technique: partition (each kind of need). Oracle: specification (the list's header).
    #[test]
    fn a_group_of_every_oracle_test_of_its_crate_reads_with_each_need() {
        assert_eq!(
            group("atomos-a\tunshare /usr/bin/zdump file=/etc/x python3/jinja2 network\twhy"),
            Some(Group {
                crate_name: "atomos-a",
                needs: vec![
                    Need::Program("unshare"),
                    Need::Program("/usr/bin/zdump"),
                    Need::File("/etc/x"),
                    Need::Module("jinja2"),
                    Need::Network,
                ],
                filter: "",
                why: "why",
            })
        );
    }

    /// Verifies: REQ-CI-42. Technique: partition (a filter or none, pinned or not). Oracle: specification (the list's header).
    #[test]
    fn a_group_with_a_filter_reads_it_and_says_whether_it_is_pinned() {
        let read = group("atomos-b\tpinned /usr/sbin/unbound\tfilter: unbound_reads\twhy");
        assert_eq!(
            read.as_ref()
                .map(|group| (group.filter, group.pinned(), group.needs.len())),
            Some(("unbound_reads", true, 2))
        );
        assert_eq!(
            group("atomos-b\tmsgfmt\twhy").map(|group| group.pinned()),
            Some(false)
        );
    }

    /// Verifies: REQ-CI-42. Technique: MC/DC (the crate, the needs and why each empty alone, against the whole row of the first test), and syntax (too few or too many columns, a third that is no filter). Oracle: specification (the list's header).
    #[test]
    fn a_row_out_of_the_form_is_no_group() {
        for row in [
            "atomos-a\tmsgfmt",
            "atomos-a\tmsgfmt\tfilter: x\twhy\tmore",
            "atomos-a\tmsgfmt\tnot a filter\twhy",
            "atomos-a\tmsgfmt\tfilter: \twhy",
            "\tmsgfmt\twhy",
            "atomos-a\t \twhy",
            "atomos-a\tmsgfmt\t",
        ] {
            assert_eq!(group(row), None, "{row:?}");
        }
    }
}
