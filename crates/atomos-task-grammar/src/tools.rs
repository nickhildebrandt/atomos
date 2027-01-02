// SPDX-License-Identifier: Apache-2.0

//! The words `doctor --for` and `setup --for` take: each a stage's word or
//! a group of stages', declared for the tree; the driver reads the same
//! words into the stages they name (`atomos_ci::tools::scope`), which its
//! test holds to these.

use std::ffi::OsStr;

use atomos_arguments::{FromArgument, Kind, Unreadable};

use crate::model::STAGES;

/// The groups of stages `--for` names besides each stage: every stage,
/// those that compile, those that compile the whole workspace, those of a
/// measurement done by hand, and those that run the crates' tests.
pub const GROUPS: [&str; 5] = ["all", "compile", "workspace", "by-hand", "tests"];

/// The stages and groups `--for` names, comma-separated, each a stage's
/// word ([`STAGES`]) or a group's ([`GROUPS`]), as the command line reads
/// them (CLI-027).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stages(pub Vec<String>);

impl FromArgument for Stages {
    const KIND: Kind = Kind::Text;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        let words = word
            .to_str()
            .ok_or_else(|| Unreadable::because("not UTF-8"))?;
        words
            .split(',')
            .map(|named| {
                if STAGES.contains(&named) || GROUPS.contains(&named) {
                    Ok(named.to_owned())
                } else {
                    Err(Unreadable::because(format!("unknown stage: {named}")))
                }
            })
            .collect::<Result<Vec<String>, Unreadable>>()
            .map(Self)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use atomos_arguments::FromArgument;

    use super::Stages;

    /// Verifies: CLI-027, `--for` takes stages and groups, comma-separated.
    /// Technique: partition -- a stage, a group, both, a word of neither.
    /// Oracle: specification (the stages' words and the groups').
    #[test]
    fn the_stages_named_are_stages_or_groups_of_them() {
        assert_eq!(
            Stages::from_argument(OsStr::new("fuzz,compile")),
            Ok(Stages(vec!["fuzz".to_owned(), "compile".to_owned()]))
        );
        assert_eq!(
            Stages::from_argument(OsStr::new("lint,lint2")).map_err(|error| error.to_string()),
            Err("unknown stage: lint2".to_owned())
        );
    }
}
