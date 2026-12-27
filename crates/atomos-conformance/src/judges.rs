// SPDX-License-Identifier: Apache-2.0

//! Every claim kind has a judge (roadmap M3.227): a kind the daemon on the
//! machine declines -- `atomos-testd`'s `answer::not_from_here` and
//! `answer::beside_the_build`, which say it elsewhere -- is asked by the
//! prober (its `answered` or `tested`; a `-not` kind by the kind it is the
//! denial of, as `tested` asks it) or answered by `atomos test` itself
//! (`report::answers`, and the run's capture, `traffic::declared_in`). A
//! kind none of them names would be said "not asked" in every run and
//! judged in none -- what `files:content` and `files:mode` were until the
//! daemon answered them -- and is a finding where the daemon declines it.
//!
//! It holds wherever the daemon's crate is, as the module contract holds
//! where the modules are: a tree without `crates/atomos-testd/` declines
//! no kind. Where it is, each file the rule reads must be, and each
//! function in it, or the rule says it was moved.
//!
//! The rule reads the tokens of those functions outside the tests, each
//! from its `fn` to the next item's (the lexer of [`crate::helpers`]), and
//! takes for a kind every string written there in a kind's form: words of
//! small letters and digits joined by `-`. What it cannot see, said: a
//! kind a judge names through a constant or builds at run time, which
//! review holds; and a kind the daemon neither answers nor declines, which
//! is no silent gap: the daemon fails it, saying it does not understand it.

use std::collections::BTreeSet;

use crate::helpers::{Kind, Lexeme, production_lexemes};
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-CLAIMS-1";

/// Where the daemon declines a kind, and the functions that do.
const DECLINES: (&str, &[&str]) = (
    "crates/atomos-testd/src/answer/mod.rs",
    &["not_from_here", "beside_the_build"],
);

/// Each judge of a kind the daemon declines: its source, and the
/// functions that name the kinds it judges -- the prober, `atomos test`'s
/// report, and its reading of the run's capture.
const JUDGES: &[(&str, &[&str])] = &[
    (
        "crates/atomos-testd/src/probe/mod.rs",
        &["answered", "tested"],
    ),
    ("crates/atomos-cli/src/testing/report.rs", &["answers"]),
    (
        "crates/atomos-config/src/expectations/traffic.rs",
        &["declared_in"],
    ),
];

/// The places the rule reads: the crates, where the daemon and its judges
/// are -- read by the driver for many rules already.
const PLACES: &[&str] = &["crates/"];

/// The daemon's crate: where it is, its refusals are, and the rule holds.
const DAEMON: &str = "crates/atomos-testd/";

/// Whether `text` is written as a claim's kind is: words of small letters
/// and digits, the first beginning with a letter, joined by `-`.
fn is_kind(text: &str) -> bool {
    text.starts_with(|first: char| first.is_ascii_lowercase())
        && text.split('-').all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

/// Every string in a kind's form that the function `name` of `lexemes`
/// holds, each with its lexeme, from its `fn` to the next one; none where
/// the file has no such function.
fn named_in<'l>(lexemes: &'l [Lexeme], name: &str) -> Option<Vec<(&'l str, &'l Lexeme)>> {
    let is_fn = |index: usize| matches!(&lexemes[index].kind, Kind::Name(word) if word == "fn");
    let start = (0..lexemes.len().saturating_sub(1)).find(|index| {
        is_fn(*index) && matches!(&lexemes[index + 1].kind, Kind::Name(word) if word == name)
    })?;
    let end = (start + 2..lexemes.len())
        .find(|index| is_fn(*index))
        .unwrap_or(lexemes.len());
    Some(
        lexemes[start..end]
            .iter()
            .filter_map(|lexeme| match &lexeme.kind {
                Kind::Text(text) if is_kind(text) => Some((text.as_str(), lexeme)),
                _ => None,
            })
            .collect(),
    )
}

/// A finding at the head of `path`, saying `message`.
fn of_the_file(path: &str, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line: 0,
        column: 0,
        rule: ID,
        message,
    }
}

/// The kinds the functions `names` of the file at `path` name, each with
/// its lexeme; or the findings of a file that is not there, no Rust, or
/// without one of them.
fn read(
    tree: &Tree,
    (path, names): (&str, &[&str]),
) -> Result<Vec<(String, Lexeme)>, Vec<Finding>> {
    let Some(bytes) = tree.file(path) else {
        return Err(vec![of_the_file(
            path,
            "is not in the index, and with it every kind it judges or declines: whether each \
             claim kind has a judge cannot be said"
                .to_owned(),
        )]);
    };
    let lexemes = production_lexemes(path, bytes, ID).map_err(|unread| vec![unread])?;
    let mut kinds = Vec::new();
    let mut findings = Vec::new();
    for name in names {
        match named_in(&lexemes, name) {
            Some(written) => kinds.extend(
                written
                    .into_iter()
                    .map(|(kind, lexeme)| (kind.to_owned(), lexeme.clone())),
            ),
            None => findings.push(of_the_file(
                path,
                format!(
                    "holds no function `{name}` outside its tests, where the rule reads the claim \
                     kinds it judges or declines: moved, say where in the rule ({ID})"
                ),
            )),
        }
    }
    if findings.is_empty() {
        Ok(kinds)
    } else {
        Err(findings)
    }
}

/// Every kind the daemon declines that no judge names, at the place it is
/// declined.
fn check(tree: &Tree) -> Vec<Finding> {
    // A tree without the daemon declines no kind: nothing to hold.
    if tree.under(&[DAEMON]).next().is_none() {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let declined = match read(tree, DECLINES) {
        Ok(declined) => declined,
        Err(unread) => {
            findings.extend(unread);
            Vec::new()
        }
    };
    let mut judged = BTreeSet::new();
    for judge in JUDGES {
        match read(tree, *judge) {
            Ok(kinds) => judged.extend(kinds.into_iter().map(|(kind, _)| kind)),
            Err(unread) => findings.extend(unread),
        }
    }
    if !findings.is_empty() {
        return findings;
    }
    if declined.is_empty() {
        return vec![of_the_file(
            DECLINES.0,
            "declines no claim kind in `not_from_here` or `beside_the_build`: the daemon's \
             refusals are no longer where the rule reads them"
                .to_owned(),
        )];
    }
    let mut said = BTreeSet::new();
    for (kind, lexeme) in declined {
        let asked = kind.strip_suffix("-not").unwrap_or(&kind);
        if judged.contains(&kind) || judged.contains(asked) || !said.insert(kind.clone()) {
            continue;
        }
        findings.push(Finding {
            path: DECLINES.0.to_owned(),
            line: lexeme.line,
            column: lexeme.column,
            rule: ID,
            message: format!(
                "declines the claim kind `{kind}`, which neither the prober asks nor atomos test \
                 answers: every such claim is said not asked, in every run, and judged in none -- \
                 answer it on the machine, or give it a judge"
            ),
        });
    }
    findings
}

/// The daemon's refusals, declining the copies' claim as well, which no
/// judge names.
const DECLINING: &str = "//! The daemon's answers.\n\n\
    /// What it declines.\n\
    fn not_from_here(kind: &str) -> Option<&'static str> {\n    \
    matches!(kind, \"port-open\" | \"exposed-not\" | \"file-matches-source\")\n        \
    .then_some(\"a network's\")\n}\n\n\
    /// What the build alone says.\n\
    fn beside_the_build(kind: &str) -> Option<&'static str> {\n    \
    (kind == \"artefact\").then_some(\"the build's\")\n}\n";

/// The daemon's refusals as a clean tree holds them.
const DECLINING_JUDGED: &str = "//! The daemon's answers.\n\n\
    /// What it declines.\n\
    fn not_from_here(kind: &str) -> Option<&'static str> {\n    \
    matches!(kind, \"port-open\" | \"exposed-not\").then_some(\"a network's\")\n}\n\n\
    /// What the build alone says.\n\
    fn beside_the_build(kind: &str) -> Option<&'static str> {\n    \
    (kind == \"artefact\").then_some(\"the build's\")\n}\n";

/// The prober's kinds: one it answers, and a denial by the kind it denies.
const PROBER: &str = "//! The prober.\n\n\
    /// Whether it answers `kind`.\n\
    fn answered(kind: &str) -> bool {\n    kind == \"port-open\" || tested(kind)\n}\n\n\
    /// Whether it tests `kind`, or the kind it denies.\n\
    fn tested(kind: &str) -> bool {\n    \
    kind.strip_suffix(\"-not\").unwrap_or(kind) == \"exposed\"\n}\n";

/// The host's answers.
const HOST: &str = "//! The report.\n\n\
    /// Whether the host answers `kind`.\n\
    fn answers(kind: &str) -> bool {\n    kind == \"artefact\"\n}\n";

/// The capture's reader.
const CAPTURE: &str = "//! The capture.\n\n\
    /// Whether the capture judges `kind`.\n\
    fn declared_in(kind: &str) -> bool {\n    kind == \"wires-encrypted\"\n}\n";

/// The four files the rule reads, as a tree that keeps it holds them:
/// every kind the daemon declines judged, a denial by the kind it denies.
const PASSING: [(&str, &str); 4] = [
    ("crates/atomos-testd/src/answer/mod.rs", DECLINING_JUDGED),
    ("crates/atomos-testd/src/probe/mod.rs", PROBER),
    ("crates/atomos-cli/src/testing/report.rs", HOST),
    ("crates/atomos-config/src/expectations/traffic.rs", CAPTURE),
];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "§7 judges",
    holds: "every claim kind the daemon on the machine declines is asked by the prober or \
            answered by atomos test",
    // Positive (decision 0279): the kinds declined, matched to the kinds
    // their judges name.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Tokens,
    check,
    breakers: &[
        Case {
            name: "a kind the daemon declines and nobody judges",
            files: &[
                ("crates/atomos-testd/src/answer/mod.rs", DECLINING),
                ("crates/atomos-testd/src/probe/mod.rs", PROBER),
                ("crates/atomos-cli/src/testing/report.rs", HOST),
                ("crates/atomos-config/src/expectations/traffic.rs", CAPTURE),
            ],
            links: &[],
        },
        Case {
            name: "the prober's kinds no longer where the rule reads them",
            files: &[
                ("crates/atomos-testd/src/answer/mod.rs", DECLINING_JUDGED),
                (
                    "crates/atomos-testd/src/probe/mod.rs",
                    "//! The prober.\n\n/// Whether it asks.\nfn asked() -> bool {\n    true\n}\n",
                ),
                ("crates/atomos-cli/src/testing/report.rs", HOST),
                ("crates/atomos-config/src/expectations/traffic.rs", CAPTURE),
            ],
            links: &[],
        },
        Case {
            name: "the judges without the daemon's refusals",
            files: &[
                ("crates/atomos-testd/src/probe/mod.rs", PROBER),
                ("crates/atomos-cli/src/testing/report.rs", HOST),
                ("crates/atomos-config/src/expectations/traffic.rs", CAPTURE),
            ],
            links: &[],
        },
        Case {
            name: "the daemon's refusals declining no kind where the rule reads them",
            files: &[
                (
                    "crates/atomos-testd/src/answer/mod.rs",
                    "//! The daemon's answers.\n\n/// What it declines.\n\
                     fn not_from_here(kind: &str) -> Option<&'static str> {\n    None\n}\n\n\
                     /// What the build alone says.\n\
                     fn beside_the_build(kind: &str) -> Option<&'static str> {\n    None\n}\n",
                ),
                ("crates/atomos-testd/src/probe/mod.rs", PROBER),
                ("crates/atomos-cli/src/testing/report.rs", HOST),
                ("crates/atomos-config/src/expectations/traffic.rs", CAPTURE),
            ],
            links: &[],
        },
        Case {
            name: "the daemon's refusals without their judges",
            files: &[("crates/atomos-testd/src/answer/mod.rs", DECLINING_JUDGED)],
            links: &[],
        },
    ],
    passers: &[
        Case {
            name: "every kind the daemon declines judged, a denial by the kind it denies",
            files: &PASSING,
            links: &[],
        },
        Case {
            name: "a tree without the daemon, which declines no kind",
            files: &[("crates/atomos-a/src/lib.rs", "//! A crate.\n")],
            links: &[],
        },
    ],
};

#[cfg(test)]
mod tests {
    //! The rule's own reading, beside the registry's breakers and passers.
    //! Technique: equivalence partitions of a string's form. Oracle: the
    //! form a claim's kind is written in (docs/boot/testd.md).

    use super::is_kind;

    #[test]
    fn a_kind_is_small_words_joined_by_a_hyphen_and_nothing_else_is() {
        for kind in ["port-open", "exposed-not", "artefact", "nts-time", "x509"] {
            assert!(is_kind(kind), "{kind}");
        }
        for text in [
            "",
            "-not",
            "port-",
            "port--open",
            "Port",
            "a port",
            "9lives",
            "a_b",
        ] {
            assert!(!is_kind(text), "{text:?}");
        }
    }
}
