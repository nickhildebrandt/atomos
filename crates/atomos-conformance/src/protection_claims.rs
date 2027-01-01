// SPDX-License-Identifier: Apache-2.0

//! M5.69 (Q-494; the coordinator's ruling 1 on protectionmatrix's review,
//! 2026-12-25): a cell of the protection matrix without its claim fails in
//! stage 1, not only when a configuration is read.
//!
//! The matrix, `crates/atomos-config/src/protection/`, holds each cell by a
//! claim it names by its kind -- `networks:peers_counted/{name}` -- and each
//! layer by the kinds of claim that hold it (`Layer::held_by`). Research
//! network-isolation §7.3 asks that a cell without a claim does not compile.
//! A configuration's matrix refuses one when it is read (`validate`, a
//! build, `atomos protection show`), and stage 2's tests read every example's;
//! what stage 1 can hold, reading the index alone, is that every kind the
//! matrix names is one the claims' derivation makes: a claim renamed or taken
//! away leaves its cell without one, and this rule names the cell's line.
//!
//! A kind is the claim's area and facet, `networks:peers_counted`. The
//! derivation, `crates/atomos-config/src/expectations/` and the hairpin's id
//! in `crates/atomos-config/src/openings.rs`, writes most ids out, and
//! assembles some from an area's prefix and a word (`format!("firewall:{}/
//! ...", if routed { "routes" } else { "closed" })`): there each word a file
//! writes alone is a facet of each area it assembles. The matrix's every
//! literal of a kind's form is read as one it names, its tests' too, which
//! name real claims.

use std::collections::{BTreeMap, BTreeSet};

use crate::flat::{Stream, Token};
use crate::syntax;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-PROTECTION-1";

/// The roadmap's row that asks for it.
const PARAGRAPH: &str = "M5.69";

/// The matrix.
const MATRIX: &str = "crates/atomos-config/src/protection/";

/// The claims' derivation.
const DERIVATION: &str = "crates/atomos-config/src/expectations/";

/// Where the hairpin's claim is named, beside its opening.
const OPENINGS: &str = "crates/atomos-config/src/openings.rs";

/// What the rule reads.
const PLACES: &[&str] = &[MATRIX, DERIVATION, OPENINGS];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every claim the protection matrix names a cell's or a layer's is one the claims' \
            derivation makes",
    verifies: &[],
    // Positive (decision 0279): every kind the matrix names is matched to
    // one the derivation makes; both are read, and neither may be empty.
    class: Class::Positive,
    set: Set::Lint,
    // The matrix's names are matched to the derivation's: a finding in one
    // file rests on another.
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Tokens,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a cell's claim renamed in the derivation",
            files: &[
                (
                    "crates/atomos-config/src/protection/matrix.rs",
                    "//! The matrix.\nfn c1(name: &str) -> String {\n    \
                     format!(\"networks:peers_counted/{name}\")\n}\n",
                ),
                (
                    "crates/atomos-config/src/expectations/firewall.rs",
                    "//! Its claims.\nfn id(name: &str) -> String {\n    \
                     format!(\"networks:peers_dropped/{name}\")\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/protection/matrix.rs",
                line: 3,
                says: "names the claim `networks:peers_counted` as a cell's or a layer's, which nothing under crates/atomos-config/src/expectations/ or",
            }]),
        },
        Breaker {
            name: "a layer's kind no file assembles",
            files: &[
                (
                    "crates/atomos-config/src/protection/mod.rs",
                    "//! The layers.\nconst HELD: [&str; 2] = [\"firewall:routes\", \
                     \"firewall:closed\"];\n",
                ),
                (
                    "crates/atomos-config/src/expectations/firewall.rs",
                    "//! Its claims.\nfn id(routed: bool) -> String {\n    \
                     format!(\"firewall:{}/a->b\", if routed { \"routes\" } else { \"open\" })\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/protection/mod.rs",
                line: 2,
                says: "names the claim `firewall:closed` as a cell's or a layer's, which nothing under crates/atomos-config/src/expectations/ or crates/atomos-config/src/openings.rs",
            }]),
        },
        Breaker {
            name: "a matrix that names no claim",
            files: &[
                (
                    "crates/atomos-config/src/protection/matrix.rs",
                    "//! The matrix.\nconst WHY: &str = \"absent by design: no claim\";\n",
                ),
                (
                    "crates/atomos-config/src/expectations/firewall.rs",
                    "//! Its claims.\nconst ID: &str = \"firewall:answers\";\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/src/protection/",
                line: 0,
                says: "names no claim, and the protection matrix's cells are held by claims it names: point the rule at where the matrix went",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "kinds written out, assembled, and the hairpin's beside its opening",
        files: &[
            (
                "crates/atomos-config/src/protection/matrix.rs",
                "//! The matrix.\nconst HELD: [&str; 4] = [\"networks:peers_counted/lan\", \
                 \"firewall:routes\", \"firewall:hairpin/lan/...\", \"ingress:dhcp_flood\"];\n\
                 const WHY: &str = \"absent by design: this machine is the destination\";\n",
            ),
            (
                "crates/atomos-config/src/expectations/firewall.rs",
                "//! Its claims.\nfn id(name: &str, routed: bool) -> [String; 2] {\n    [\n        \
                 format!(\"networks:peers_counted/{name}\"),\n        \
                 format!(\"firewall:{}/a->b\", if routed { \"routes\" } else { \"closed\" }),\n    \
                 ]\n}\n",
            ),
            (
                "crates/atomos-config/src/expectations/ingress.rs",
                "//! Its claims.\nconst FLOODS: [&str; 1] = [\"dhcp_flood\"];\nfn id(claim: &str) \
                 -> String {\n    format!(\"ingress:{claim}/lan\")\n}\n",
            ),
            (
                "crates/atomos-config/src/openings.rs",
                "//! The openings.\nfn claim() -> String {\n    \
                 format!(\"firewall:hairpin/{}/{}\", 1, 2)\n}\n",
            ),
        ],
        links: &[],
    }]),
};

/// The kind a literal `value` names, where it has a claim's form: an area
/// and a facet, each lower-case words joined by underscores, then nothing or
/// the rest of an id after a slash.
fn kind(value: &str) -> Option<&str> {
    let (area, rest) = value.split_once(':')?;
    let facet = rest.split_once('/').map_or(rest, |(facet, _)| facet);
    let word = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
    };
    (word(area) && word(facet)).then(|| &value[..area.len() + 1 + facet.len()])
}

/// The area a literal `value` assembles an id of, `firewall` of
/// `firewall:{}/...`: an area, then its facet left to a value.
fn assembled(value: &str) -> Option<&str> {
    let (area, rest) = value.split_once(':')?;
    (rest.starts_with('{')
        && !area.is_empty()
        && area
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_'))
    .then_some(area)
}

/// Whether a literal `value` is a word a file may assemble a facet of.
fn is_word(value: &str) -> bool {
    value.starts_with(|first: char| first.is_ascii_lowercase())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
}

/// Every string literal of `tokens`, a file's read flat, with its line
/// and column.
fn literals(tokens: Stream<'_>, into: &mut Vec<(String, usize, usize)>) {
    for token in tokens {
        match &token {
            Token::Group(group) => literals(group.stream(), into),
            Token::Literal(literal) => {
                if let Some(value) = syntax::string_value(&token) {
                    let (line, column) = syntax::place(literal.span());
                    into.push((value, line, column));
                }
            }
            Token::Ident(_) | Token::Punct(_) => {}
        }
    }
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut named: Vec<(String, String, usize, usize)> = Vec::new();
    let mut made = BTreeSet::new();
    for (path, bytes) in tree.under(PLACES) {
        if !syntax::is_rust(path) {
            continue;
        }
        let tokens = match syntax::lexed(path, bytes, PARAGRAPH) {
            Ok((_, tokens)) => tokens,
            Err(finding) => {
                findings.push(finding);
                continue;
            }
        };
        let mut found = Vec::new();
        literals(tokens.stream(), &mut found);
        if path.starts_with(MATRIX) {
            for (value, line, column) in found {
                if let Some(kind) = kind(&value) {
                    named.push((kind.to_owned(), path.to_owned(), line, column));
                }
            }
            continue;
        }
        let areas: BTreeSet<&str> = found
            .iter()
            .filter_map(|(value, _, _)| assembled(value))
            .collect();
        for (value, _, _) in &found {
            if let Some(kind) = kind(value) {
                made.insert(kind.to_owned());
            }
            if is_word(value) {
                made.extend(areas.iter().map(|area| format!("{area}:{value}")));
            }
        }
    }
    // Where claims are derived and the matrix names none, the matrix went
    // elsewhere and the rule would read nothing; a tree that derives no
    // claim -- another repository's shape, the CI's own fixtures of a tier
    // -- has no cell to hold.
    if named.is_empty() && !made.is_empty() {
        findings.push(Finding {
            path: MATRIX.to_owned(),
            line: 0,
            column: 0,
            rule: ID,
            message: "names no claim, and the protection matrix's cells are held by claims it \
                      names: point the rule at where the matrix went"
                .to_owned(),
        });
    }
    let mut said = BTreeMap::new();
    for (kind, path, line, column) in named {
        if !made.contains(&kind) {
            said.entry((path, line, column)).or_insert(kind);
        }
    }
    findings.extend(said.into_iter().map(|((path, line, column), kind)| Finding {
        path,
        line,
        column,
        rule: ID,
        message: format!(
            "names the claim `{kind}` as a cell's or a layer's, which nothing under {DERIVATION} \
             or {OPENINGS} derives: a cell without its claim (research network-isolation \
             \u{a7}7.3); derive it, or name the claim that holds the cell"
        ),
    }));
    findings
}

#[cfg(test)]
mod tests {
    use super::{DERIVATION, MATRIX, OPENINGS, RULE, assembled, check, kind};
    use crate::Case;

    /// A finding as a breaker's expected: its path, its line, its message.
    type Said = (String, usize, String);

    /// Verifies: REQ-FIREWALL-72. Technique: partition. Oracle: the claims'
    /// id form, `<area>:<facet>[/<rest>]`, and a reason's sentence beside it.
    #[test]
    fn a_kind_is_a_claim_s_area_and_facet_and_a_sentence_is_none() {
        assert_eq!(
            kind("networks:peers_counted/{name}"),
            Some("networks:peers_counted")
        );
        assert_eq!(kind("firewall:answers"), Some("firewall:answers"));
        assert_eq!(kind("firewall:hairpin/lan/..."), Some("firewall:hairpin"));
        for none in [
            "absent by design: this machine",
            "firewall:",
            ":answers",
            "firewall:{}/{from}->{to}",
            "Firewall:answers",
            "C1 lan: its other clients",
        ] {
            assert_eq!(kind(none), None, "{none}");
        }
        assert_eq!(assembled("firewall:{}/{from}->{to}"), Some("firewall"));
        assert_eq!(assembled("ingress:{claim}/{name}"), Some("ingress"));
        assert_eq!(assembled("firewall:answers/{name}"), None);
    }

    /// Verifies: REQ-FIREWALL-72. Technique: partition. Oracle: the rule's
    /// statement -- a cell without its claim -- of which a tree that derives
    /// no claim and has no matrix, as the CI's fixtures of a commit tier
    /// are, has none.
    #[test]
    fn a_tree_that_derives_no_claim_and_has_no_matrix_holds_no_cell_to_find() {
        let fixture = Case {
            name: "the shape of the CI's fixtures",
            files: &[
                ("crates/member/src/lib.rs", "//! A member.\n"),
                (
                    "crates/atomos-config/src/expectations/mod.rs",
                    "//! The expectations.\nconst UNIT: &str = \"[Unit]\\nDescription=a \
                     unit\\n\";\n",
                ),
            ],
            links: &[],
        };
        assert_eq!(check(&fixture.tree()), Vec::new());
    }

    /// Verifies: REQ-FIREWALL-72. Technique: partition. Oracle: the rule
    /// reads Rust alone, and a file it cannot read is a finding where it is,
    /// never a pass (decision 0279's positive class).
    #[test]
    fn a_page_beside_the_code_is_passed_over_and_code_cut_short_is_a_finding() {
        let tree = Case {
            name: "a page and a file cut short",
            files: &[
                (
                    "crates/atomos-config/src/protection/matrix.rs",
                    "//! The matrix.\nconst HELD: &str = \"firewall:answers/lan\";\n",
                ),
                (
                    "crates/atomos-config/src/protection/notes.md",
                    "The cells name `firewall:gone/lan`.\n",
                ),
                (
                    "crates/atomos-config/src/expectations/firewall.rs",
                    "//! Its claims.\nconst ID: &str = \"firewall:answers\";\n",
                ),
                (
                    "crates/atomos-config/src/expectations/cut.rs",
                    "//! Cut short.\nconst ID: &str = \"firewall:\n",
                ),
            ],
            links: &[],
        }
        .tree();
        let found: Vec<(String, &str)> = check(&tree)
            .into_iter()
            .map(|finding| (finding.path, finding.rule))
            .collect();
        assert_eq!(
            found,
            [(format!("{DERIVATION}cut.rs"), "M5.69")],
            "the page is passed over, the cut file is the one finding"
        );
    }

    /// Verifies: REQ-FIREWALL-72. Technique: partition. Oracle: the review's
    /// ruling 1 (a cell without a claim fails in stage 1) and the rule's
    /// wording. Each breaker is found for what it breaks, where it breaks it.
    #[test]
    fn each_breaker_is_found_for_what_it_breaks_where_it_breaks_it() {
        let unmade = |kind: &str| {
            format!(
                "names the claim `{kind}` as a cell's or a layer's, which nothing under \
                 {DERIVATION} or {OPENINGS} derives: a cell without its claim (research \
                 network-isolation \u{a7}7.3); derive it, or name the claim that holds the cell"
            )
        };
        let expected: Vec<(&str, Vec<Said>)> = vec![
            (
                "a cell's claim renamed in the derivation",
                vec![(
                    format!("{MATRIX}matrix.rs"),
                    3,
                    unmade("networks:peers_counted"),
                )],
            ),
            (
                "a layer's kind no file assembles",
                vec![(format!("{MATRIX}mod.rs"), 2, unmade("firewall:closed"))],
            ),
            (
                "a matrix that names no claim",
                vec![(
                    MATRIX.to_owned(),
                    0,
                    "names no claim, and the protection matrix's cells are held by claims it \
                     names: point the rule at where the matrix went"
                        .to_owned(),
                )],
            ),
        ];
        assert_eq!(expected.len(), RULE.breakers.all().len());
        for (name, findings) in &expected {
            let breaker = RULE
                .breakers
                .all()
                .iter()
                .find(|breaker| breaker.name == *name)
                .expect("a breaker of the name");
            let found: Vec<Said> = check(&breaker.tree())
                .into_iter()
                .map(|finding| (finding.path, finding.line, finding.message))
                .collect();
            assert_eq!(found, *findings, "{name}");
        }
    }
}
