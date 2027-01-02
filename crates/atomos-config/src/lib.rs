// SPDX-License-Identifier: Apache-2.0

//! Configuration schema, parsing and validation.
//!
//! Configuration is data. This crate does not know `atomos-engine` and never
//! reaches forward into execution (CONTRIBUTING.md §5). Every error it produces
//! carries the file, line and column it came from, and that provenance survives
//! every layer above (§6).
//!
//! It also derives the [expectations] a configuration implies:
//! every declaration is a claim about the finished system, and the claim lives
//! next to the field that makes it so that neither can be changed without the
//! other being noticed (§7, master prompt section 23).

#![forbid(unsafe_code)]

pub mod accounts;
pub mod advisories;
pub mod block;
pub mod caveats;
pub mod choices;
mod coherence;
pub mod commands;
pub mod conflicts;
pub mod country;
pub mod coverage;
pub mod debian;
pub mod decisions;
pub mod diagnostic;
pub mod error;
pub mod expectations;
pub mod filtering;
pub mod ingress;
pub mod inputs;
pub mod ipe;
pub mod ipv6;
pub mod layers;
pub mod layout;
pub mod links;
pub mod machine;
pub mod media;
pub mod memory;
pub mod name;
pub mod observation;
pub mod openings;
pub mod os_release;
pub mod project;
pub mod proprietary;
pub mod protection;
pub mod protocols;
#[cfg(any(test, feature = "recommended"))]
pub mod recommended;
pub mod reflection;
pub mod repairs;
pub mod requirements;
pub mod risk;
pub mod schema;
pub mod seat;
pub mod single_points;
pub mod state;
pub mod substitution;
pub mod threats;
pub mod unbuilt;
pub mod warnings;
pub mod workload;

use crate::error::{Error, Location};

/// What the reader said, for the person who wrote the file: its reason
/// alone, in the file's terms, as `atomos-yaml` says every refusal -- the
/// position goes in front with the file's name -- but for the keys offered
/// where a key is unknown: a key that left the language is read only to be
/// refused, and offered nowhere, and a near miss of one its block refuses
/// says why it went (`schema::removed`); a key of the `files` block written
/// in a test's `files` says why a test's file has none
/// (`schema::operator_tests::not_a_test_s`); and a key of the language
/// written in a block of the project's files that is not its home says
/// where its home is (`layout::elsewhere`, decision 0282's layout).
///
/// The reader's words quote no value: any of them can be a secret written
/// where a reference belongs, and a parse error goes to a terminal, a CI
/// log, a screenshot (§6). The line is shown beside them, its values masked
/// ([`diagnostic`]).
pub(crate) fn parser_said(error: &atomos_yaml::Error) -> String {
    let atomos_yaml::Kind::UnknownField { field, expected } = error.kind() else {
        return error.kind().to_string();
    };
    let field = field.as_str();
    let offered = offered(expected).join(", ");
    // A key of another home is that key, written in the wrong place: said
    // before any near miss is guessed at.
    let why = crate::layout::elsewhere(field)
        .or_else(|| crate::schema::removed::meant(field, expected).map(str::to_owned))
        .or_else(|| {
            crate::schema::operator_tests::not_a_test_s(field, expected).map(str::to_owned)
        });
    match why {
        Some(why) => format!("unknown field `{field}`, expected one of {offered}; {why}"),
        None => format!("unknown field `{field}`, expected one of {offered}"),
    }
}

/// What the reader's refusal suggests be written instead: for a key nobody
/// knows, the key of its block nearest it, where it is no key of another
/// home and none of the block's removed keys says why it went; else the
/// reader's own ([`atomos_yaml::Kind::help`]). A renamed key is a key nobody
/// knows, its successor among its block's keys, and nothing says it was
/// ever another (decision 0082).
pub(crate) fn parser_help(error: &atomos_yaml::Error) -> Option<String> {
    if !matches!(error.kind(), atomos_yaml::Kind::UnknownField { .. }) {
        return error.kind().help();
    }
    let near = meant(error);
    (!near.is_empty()).then(|| {
        format!(
            "did you mean {}?",
            atomos_text_location::near::either(&near)
        )
    })
}

/// The keys of its block the reader takes a key nobody knows for -- those
/// [`parser_help`] suggests: none for any other refusal, and none for a key
/// of another home or one a removed key's note explains.
pub(crate) fn meant(error: &atomos_yaml::Error) -> Vec<&'static str> {
    let atomos_yaml::Kind::UnknownField { field, expected } = error.kind() else {
        return Vec::new();
    };
    let field = field.as_str();
    if crate::layout::elsewhere(field).is_some()
        || crate::schema::removed::meant(field, expected).is_some()
        || crate::schema::operator_tests::not_a_test_s(field, expected).is_some()
    {
        return Vec::new();
    }
    atomos_text_location::near::nearest(field, offered(expected))
}

/// The keys a block offers: those it takes, but a removed one's.
fn offered(expected: &'static [&'static str]) -> Vec<&'static str> {
    expected
        .iter()
        .filter(|key| !crate::schema::removed::is_removed(key, expected))
        .copied()
        .collect()
}

/// The field the reader refused a text at, as the configuration's errors
/// name it: for a key none of its table's fields has, the table's field and
/// the key. atomos-yaml says that refusal at the table and keeps the key
/// for this crate's own sentence alone (`atomos_yaml::Key`), which names
/// it, with the line it stands on, until 05-refusalkinds' block ends that
/// debt (CONTRIBUTING rule 48).
pub(crate) fn parser_field(error: &atomos_yaml::Error) -> String {
    match error.kind() {
        atomos_yaml::Kind::UnknownField { field, .. } if error.field().is_empty() => {
            field.as_str().to_owned()
        }
        atomos_yaml::Kind::UnknownField { field, .. } => {
            format!("{}.{}", error.field(), field.as_str())
        }
        _ => error.field().to_owned(),
    }
}

/// Where the reader refused a text, as the configuration's errors say it.
pub(crate) const fn parser_location(error: &atomos_yaml::Error) -> Location {
    Location {
        line: error.location().line(),
        column: error.location().column(),
    }
}

/// The fields, by their paths, where an empty list says something of its
/// own: a test's `reachable: []`, no port answers; `updates.reachable_from:
/// []`, no network reaches the receiver -- versions by stick alone (decision
/// 0098); `threats: []`, no threat feed is taken, a weakening acknowledged
/// (Q-518, decision 0100); `desktop.applications: []`, the desktop's
/// session alone, with no application (roadmap M22.298).
const EMPTY_MEANS_SOMETHING: &[&str] = &[
    "tests.reachable",
    "updates.reachable_from",
    "threats",
    "desktop.applications",
];

/// Refuse a field written with nothing in it -- `key:` alone, `~`, `null`,
/// `[]` or `{}` -- where leaving it out says the same: it is the absent field
/// with more letters, and a reader cannot tell whether something was meant to
/// be there ([the rules](../../../docs/schema/rules.md#defaults-and-absence)).
/// Read off the text, as the schema's types cannot tell a list written
/// empty from one not written.
fn nothing_written(path: &str, source: &str) -> Result<(), Error> {
    let lines: Vec<&str> = source.lines().collect();
    // The keys above this line, by the column each starts at, so that a
    // refusal names the field as the configuration writes its path.
    let mut above: Vec<(usize, &str)> = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let code = line.split(" #").next().unwrap_or(line).trim_end();
        let indent = code.len() - code.trim_start().len();
        let (column, content) = match code.trim_start().strip_prefix("- ") {
            Some(item) => (indent + 2, item.trim_start()),
            None => (indent, code.trim_start()),
        };
        let Some((key, value)) = content.split_once(':') else {
            continue;
        };
        if key.is_empty()
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        {
            continue;
        }
        above.retain(|(at, _)| *at < column);
        let field = above
            .iter()
            .map(|(_, key)| *key)
            .chain([key])
            .collect::<Vec<_>>()
            .join(".");
        above.push((column, key));
        let value = value.trim();
        let empty = match value {
            "~" | "null" | "{}" => true,
            "[]" => !EMPTY_MEANS_SOMETHING.contains(&field.as_str()),
            "" => {
                // Something below it, deeper -- or a list at its own depth,
                // which YAML lets a key have -- is what it holds.
                !lines[index + 1..]
                    .iter()
                    .map(|next| next.split(" #").next().unwrap_or(next).trim_end())
                    .find(|next| !next.trim().is_empty() && !next.trim_start().starts_with('#'))
                    .is_some_and(|next| {
                        let at = next.len() - next.trim_start().len();
                        at > column || (at == column && next.trim_start().starts_with("- "))
                    })
            }
            _ => false,
        };
        if empty {
            return Err(error::Invalid {
                path: path.to_owned(),
                location: Location {
                    line: u64::try_from(index + 1).unwrap_or(u64::MAX),
                    column: u64::try_from(column + 1).unwrap_or(1),
                },
                field,
                problem: "written with nothing in it".to_owned(),
                expected: "what the field holds, or the field left out".to_owned(),
                found: if value.is_empty() {
                    format!("{key}: and nothing after it")
                } else {
                    format!("{key}: {value}")
                },
                remedy: "a field with nothing in it says what leaving it out says; take it out, \
                         or write what it was meant to hold"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use atomos_arguments::{Command, Environment, Flag, Program};
    use serde::Deserialize;

    /// A block of two keys, as the schema's blocks refuse a key they lack.
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Block {
        #[serde(rename = "port")]
        _port: Option<u8>,
        #[serde(rename = "sort")]
        _sort: Option<u8>,
    }

    static PORT: Flag = Flag::long("port", "the port");
    static SORT: Flag = Flag::long("sort", "the order");
    static ROOT: Command = Command {
        flags: &[&PORT, &SORT],
        ..Command::named("probe", "Take the same two names")
    };
    static PROGRAM: Program = Program {
        root: &ROOT,
        usage: 2,
        exits: &[],
    };

    /// Verifies: REQ-ARG-2. Technique: partition (a name one letter from
    /// one, one letter from both, two letters swapped, too far from
    /// either). Oracle: differential (the configuration's key and the
    /// command line's long option, each refused by its own reader, are
    /// answered by one function with one threshold, archreview-r117).
    #[test]
    fn a_mistyped_key_and_a_mistyped_option_of_one_distance_get_one_answer() {
        for mistyped in ["pord", "bort", "psot", "frobnicate"] {
            let Err(refused) = atomos_yaml::read::<Block>(&format!("{mistyped}: 1\n")) else {
                panic!("{mistyped} is no key of the block");
            };
            let key = super::meant(&refused);
            let Err(error) = atomos_arguments::read(
                &PROGRAM,
                &[OsString::from(format!("--{mistyped}"))],
                &Environment::default(),
            ) else {
                panic!("--{mistyped} is no option");
            };
            assert_eq!(key, error.nearest(), "{mistyped}");
        }
        let Err(refused) = atomos_yaml::read::<Block>("bort: 1\n") else {
            panic!("bort is no key");
        };
        assert_eq!(super::meant(&refused), ["port", "sort"]);
    }
}
