// SPDX-License-Identifier: Apache-2.0

//! §7a.5: a requirement of the vault or the TPM verified by fault
//! injection has a test that injects its fault and says so.
//!
//! Class T (test registry, decision 0279): the rule is a property over the
//! tests' traces, read against the book.
//!
//! The vault's and the TPM's requirements guard the keys a machine's
//! secrets and its evidence rest on, and roadmap M0.23 has every error
//! branch of their code reached by fault injection first (Q-315). A
//! requirement of the areas VAULT and TPM that is in force and met -- in
//! force, or in force until a roadmap row supersedes it; not one a row
//! still has to meet (`in force; not met until`), whose tests come with
//! the code that meets it -- and whose Verified by cell names
//! `fault-injection` among its `test:` techniques is traced, by its id
//! and that technique, by a test: a function of a crate whose
//! documentation's trace (§7a rule 4) names the id in its `Verifies:` list
//! and `fault-injection` in its `Technique:` list, rule 6's word as its
//! table writes it -- `fault injection`, two words, is none. The trace is
//! read whole, over every line it is wrapped over
//! ([`crate::obsolete::inventory::traced`]). A test is a `#[test]`
//! function (`#[tokio::test]` too), a property test's function inside a
//! macro's body (`proptest!`), or any function of a test target's files
//! under a crate's `tests/`, where a `harness = false` target's trials
//! call functions no attribute marks.
//!
//! A requirement no test traces so yet is a row of
//! `ci/fault-injection-owed.tsv`, a list of exceptions: its id, then its
//! debt's last day and roadmap row -- the carrier of the requirement's own
//! area --, and the three things Q-315 has an exception say: what its test
//! owes, why none injects it yet, and what covers the requirement
//! meanwhile (`owes: ...; why: ...; meanwhile: ...`). A row that names no
//! requirement owed -- one a test traces, one superseded, one no page
//! holds -- is a finding, so the list only shrinks, and so is one whose
//! reason does not say the three; the row's debt is the lists' rule's
//! (C-LISTS-1). A requirement neither traced nor
//! listed is a finding at its row of its page, and a file of a crate that
//! names the technique and is no Rust the rule can read is one too (fail
//! closed). What it cannot see: whether the test injects the fault it
//! says, which review holds, and a test a macro writes other than inside
//! a macro's body after `#[test]`.

use std::collections::BTreeSet;

use syn::visit::{self, Visit};

use crate::listed::Listed;
use crate::obsolete::inventory::{documentation, in_tokens, traced};
use crate::syntax;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-SPEC-4";

/// The places it reads: the crates' tests, the book and the list.
const PLACES: &[&str] = &["crates/", super::DIRECTORY, LIST];

/// The requirements owed a test of fault injection that none traces yet.
const LIST: &str = "ci/fault-injection-owed.tsv";

/// How a row of the list is written, as a finding of a row without a
/// column says.
const FORM: &str = "the requirement's id, a tab, its debt's until: and row:, and `owes: <the fault \
                    its test owes>; why: <why none injects it yet>; meanwhile: <what covers it>`";

/// The three parts of a row's reason, in their order (Q-315: what, why,
/// and how it is covered instead).
const PARTS: [&str; 3] = ["owes: ", "; why: ", "; meanwhile: "];

/// The areas whose requirements the rule holds, by their ids' prefix.
const AREAS: &[&str] = &["REQ-VAULT-", "REQ-TPM-"];

/// Rule 6's technique, as its table writes it.
const TECHNIQUE: &str = "fault-injection";

/// What a finding of a requirement no test traces says, after its id.
const FOUND: &str = "names fault-injection among the techniques that verify it, and no test \
                     traces it with that technique: say `Verifies: <its id>. Technique: \
                     fault-injection.` on the test that injects its fault -- rule 6's word, \
                     hyphened --, or list it in ci/fault-injection-owed.tsv with its debt's \
                     until: and row: and the fault its test owes";

/// Whether the rule reads the file at `path` of `tree` as Rust: a Rust
/// file that names the technique, which alone can hold a test that traces
/// it.
fn reads_rust(tree: &Tree, path: &str) -> bool {
    syntax::is_rust(path)
        && tree
            .file(path)
            .is_some_and(|bytes| syntax::holds(bytes, TECHNIQUE.as_bytes()))
}

/// The ids the tests of a file trace with the technique.
struct Traced<'a> {
    /// Whether the file is a test target's, under its crate's `tests/`,
    /// whose every function a trial may call.
    targets: bool,
    /// The ids, of every file read so far.
    ids: &'a mut BTreeSet<String>,
}

impl Traced<'_> {
    /// The ids of the trace `documentation` holds, where it names the
    /// technique.
    fn trace(&mut self, documentation: &str) {
        let trace = traced(documentation);
        if trace
            .techniques
            .iter()
            .any(|technique| technique == TECHNIQUE)
        {
            self.ids.extend(trace.ids);
        }
    }
}

impl<'ast> Visit<'ast> for Traced<'_> {
    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        if self.targets || syntax::is_test_function(&function.attrs) {
            self.trace(&documentation(&function.attrs));
        }
        visit::visit_item_fn(self, function);
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        for (_, documentation, _) in in_tokens(invoked.tokens.clone()) {
            self.trace(&documentation);
        }
    }
}

/// Every requirement owed a test of fault injection that no test traces
/// with the technique and the list does not name, every row of the list
/// that names no such requirement, and every file the rule cannot read.
fn check(tree: &Tree) -> Vec<Finding> {
    let (list, mut findings) = Listed::read(tree, LIST, 1, ID, FORM);
    findings.extend(unexplained(tree));
    let mut ids = BTreeSet::new();
    for (path, file) in syntax::parsed(tree, &["crates/"], reads_rust, ID, &mut findings) {
        let mut reader = Traced {
            targets: syntax::within_crate(path).starts_with("tests/"),
            ids: &mut ids,
        };
        reader.visit_file(&file);
    }
    let mut kept = Vec::new();
    for requirement in super::requirements(tree) {
        let owed = AREAS.iter().any(|area| requirement.id.starts_with(area))
            && requirement.in_force
            && requirement.carrier.is_none()
            && requirement
                .techniques
                .iter()
                .any(|technique| technique == TECHNIQUE);
        if !owed || ids.contains(&requirement.id) {
            continue;
        }
        if list.admits(&[requirement.id.as_str()]) {
            kept.push(vec![requirement.id]);
            continue;
        }
        findings.push(Finding {
            path: requirement.path,
            line: requirement.line,
            column: 1,
            rule: ID,
            message: format!("{} {FOUND}", requirement.id),
        });
    }
    findings.extend(list.unused(tree, &kept, ID, |key| {
        format!(
            "lists {}, which is no requirement of the vault or the TPM in force and met, verified \
             by fault-injection, that no test traces so",
            key.join(" ")
        )
    }));
    findings
}

/// Every row of the list whose reason does not say, in their order, what
/// its test owes, why none injects it yet and what covers it meanwhile
/// ([`PARTS`]), each part said: a row that says the fault alone leaves a
/// reader unable to tell a deferral from an oversight.
fn unexplained(tree: &Tree) -> Vec<Finding> {
    let text = String::from_utf8_lossy(tree.file(LIST).unwrap_or_default());
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|(index, line)| {
            // A row without a reason is the lists' reader's finding alone.
            let (id, rest) = line.split_once('\t')?;
            // The reason is its last column, after the debt's.
            let reason = rest.rsplit('\t').next().unwrap_or(rest);
            (!rest.trim().is_empty() && !explained(reason)).then(|| Finding {
                path: LIST.to_owned(),
                line: index + 1,
                column: 0,
                rule: ID,
                message: format!(
                    "lists {id} without saying what its test owes, why none injects it yet and \
                     what covers it meanwhile (Q-315): write `owes: ...; why: ...; meanwhile: ...`"
                ),
            })
        })
        .collect()
}

/// Whether `reason` says each of [`PARTS`] in their order, each followed
/// by words of its own.
fn explained(reason: &str) -> bool {
    let mut rest = reason;
    for part in PARTS {
        let Some((before, after)) = rest.split_once(part) else {
            return false;
        };
        // The first part leads the reason; each other one ends the words of
        // the part before it, which are there.
        if (part == PARTS[0] && !before.is_empty())
            || (part != PARTS[0] && before.trim().is_empty())
        {
            return false;
        }
        rest = after;
    }
    !rest.trim().is_empty()
}

/// The page of the vault, the path every case writes it at.
const PAGE: &str = "docs/specification/vault.md";

/// The file of the vault's crate the cases write its tests in.
const TESTS: &str = "crates/atomos-vault/src/lib.rs";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every requirement of the vault and the TPM in force and met that names \
            fault-injection among its techniques is traced by a test with that technique, or \
            ci/fault-injection-owed.tsv lists it as a debt saying what its test owes, why and \
            what covers it meanwhile, and the list names no other",
    verifies: &[],
    // A property over the tests' traces, read against the book (decision
    // 0279's class T).
    class: Class::TestRegistry,
    set: Set::Lint,
    // A requirement on its page is judged by every crate's tests and by
    // the list: a finding rests on other files.
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a requirement verified by fault-injection that no test traces",
            files: &[(
                PAGE,
                "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
                 | --- | --- | --- | --- | --- | --- | --- |\n\
                 | REQ-VAULT-1 | The vault shall open whole. | Q-115 | in force | reliability | \
                 critical | test: partition, fault-injection |\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: PAGE,
                line: 3,
                says: "REQ-VAULT-1 names fault-injection among the techniques that verify it, and no test traces it with that technique",
            }]),
        },
        Breaker {
            name: "a requirement in force until a row whose one test writes the technique in two \
                   words, and whose other test names another technique",
            files: &[
                (
                    PAGE,
                    "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
                     | --- | --- | --- | --- | --- | --- | --- |\n\
                     | REQ-VAULT-1 | The vault shall open whole. | Q-115 | in force until M4.12; \
                     then superseded by Q-115 | reliability | critical | test: fault-injection |\n",
                ),
                (
                    TESTS,
                    "#[cfg(test)]\nmod tests {\n    \
                     /// Verifies: REQ-VAULT-1. Technique: fault injection. Oracle: x.\n    \
                     #[test]\n    fn a_cut_vault_opens() {}\n\n    \
                     /// Verifies: REQ-VAULT-1. Technique: partition. Oracle: x.\n    \
                     #[test]\n    fn a_whole_vault_opens() {}\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: PAGE,
                line: 3,
                says: "REQ-VAULT-1 names fault-injection among the techniques that verify it, and no test traces it with that technique",
            }]),
        },
        Breaker {
            name: "a requirement of the TPM traced by a function of a crate's code that is no test",
            files: &[
                (
                    PAGE,
                    "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
                     | --- | --- | --- | --- | --- | --- | --- |\n\
                     | REQ-TPM-1 | The signer shall refuse a TPM that does not answer. | Q-115 | \
                     in force | security | critical | test: fault-injection |\n",
                ),
                (
                    "crates/atomos-tpm/src/lib.rs",
                    "/// Verifies: REQ-TPM-1. Technique: fault-injection. Oracle: x.\n\
                     fn refused() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: PAGE,
                line: 3,
                says: "REQ-TPM-1 names fault-injection among the techniques that verify it, and no test traces it with that technique",
            }]),
        },
        Breaker {
            name: "rows of the list for a requirement a test traces, one superseded and one no \
                   page holds",
            files: &[
                (
                    PAGE,
                    "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
                     | --- | --- | --- | --- | --- | --- | --- |\n\
                     | REQ-VAULT-1 | The vault shall open whole. | Q-115 | in force | \
                     reliability | critical | test: fault-injection |\n\
                     | REQ-VAULT-2 | The vault shall open once. | Q-115 | superseded by Q-115 | \
                     reliability | critical | test: fault-injection |\n",
                ),
                (
                    TESTS,
                    "#[cfg(test)]\nmod tests {\n    \
                     /// Verifies: REQ-VAULT-1. Technique: fault-injection. Oracle: x.\n    \
                     #[test]\n    fn a_cut_vault_opens() {}\n}\n",
                ),
                (
                    LIST,
                    "REQ-VAULT-1\tuntil: 2027-03-31\trow: M0.23\towes: a power cut; why: no \
                     seam; meanwhile: nothing yet\n\
                     REQ-VAULT-2\tuntil: 2027-03-31\trow: M0.23\towes: a power cut; why: no \
                     seam; meanwhile: nothing yet\n\
                     REQ-VAULT-9\tuntil: 2027-03-31\trow: M0.23\towes: a power cut; why: no \
                     seam; meanwhile: nothing yet\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: LIST,
                    line: 1,
                    says: "lists REQ-VAULT-1, which is no requirement of the vault or the TPM in force and met, verified by fault-injection, that no test traces so",
                },
                Expected {
                    path: LIST,
                    line: 2,
                    says: "lists REQ-VAULT-2, which is no requirement of the vault or the TPM in force and met, verified by fault-injection, that no test traces so",
                },
                Expected {
                    path: LIST,
                    line: 3,
                    says: "lists REQ-VAULT-9, which is no requirement of the vault or the TPM in force and met, verified by fault-injection, that no test traces so",
                },
            ]),
        },
        Breaker {
            name: "rows of the list that say the fault alone, no why, no meanwhile, and the \
                   three out of their order",
            files: &[
                (
                    PAGE,
                    "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
                     | --- | --- | --- | --- | --- | --- | --- |\n\
                     | REQ-VAULT-1 | The vault shall open whole. | Q-115 | in force | \
                     reliability | critical | test: fault-injection |\n\
                     | REQ-VAULT-2 | The vault shall open once. | Q-115 | in force | \
                     reliability | critical | test: fault-injection |\n\
                     | REQ-VAULT-3 | The vault shall open at any cut. | Q-115 | in force | \
                     reliability | critical | test: fault-injection |\n\
                     | REQ-VAULT-4 | The vault shall open after a lost disk. | Q-115 | in force | \
                     reliability | critical | test: fault-injection |\n",
                ),
                (
                    LIST,
                    "REQ-VAULT-1\tuntil: 2027-03-31\trow: M0.23\ta power cut\n\
                     REQ-VAULT-2\tuntil: 2027-03-31\trow: M0.23\towes: a power cut; why: ; \
                     meanwhile: nothing yet\n\
                     REQ-VAULT-3\tuntil: 2027-03-31\trow: M0.23\towes: a power cut; why: no \
                     seam\n\
                     REQ-VAULT-4\tuntil: 2027-03-31\trow: M0.23\twhy: no seam; owes: a lost \
                     disk; meanwhile: nothing yet\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: LIST,
                    line: 1,
                    says: "lists REQ-VAULT-1 without saying what its test owes, why none injects it yet and what covers it meanwhile",
                },
                Expected {
                    path: LIST,
                    line: 2,
                    says: "lists REQ-VAULT-2 without saying what its test owes, why none injects it yet and what covers it meanwhile",
                },
                Expected {
                    path: LIST,
                    line: 3,
                    says: "lists REQ-VAULT-3 without saying what its test owes, why none injects it yet and what covers it meanwhile",
                },
                Expected {
                    path: LIST,
                    line: 4,
                    says: "lists REQ-VAULT-4 without saying what its test owes, why none injects it yet and what covers it meanwhile",
                },
            ]),
        },
        Breaker {
            name: "a file of a crate that names the technique and does not parse",
            files: &[(TESTS, "/// Technique: fault-injection.\nfn f( {")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: TESTS,
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "requirements traced with the technique by a test whose trace is wrapped, by a \
               property test, by a trial's function under tests/ and by an async test; one \
               listed; one superseded, one not met yet, one of another technique and one of \
               another area, none traced; and a file that does not parse and names no technique",
        files: &[
            (
                PAGE,
                "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
                 | --- | --- | --- | --- | --- | --- | --- |\n\
                 | REQ-VAULT-1 | The vault shall open whole. | Q-115 | in force | reliability | \
                 critical | test: partition, fault-injection; inspection: the review |\n\
                 | REQ-VAULT-2 | The vault shall open once. | Q-115 | in force until M4.12; then \
                 superseded by Q-115 | reliability | critical | test: fault-injection |\n\
                 | REQ-VAULT-3 | The vault shall open at any cut. | Q-115 | in force | reliability \
                 | critical | test: property, fault-injection |\n\
                 | REQ-VAULT-4 | The vault shall open after a refused write. | Q-115 | in force | \
                 reliability | critical | test: fault-injection |\n\
                 | REQ-VAULT-5 | The vault shall open after a lost disk. | Q-115 | in force | \
                 reliability | critical | test: fault-injection |\n\
                 | REQ-VAULT-6 | The vault shall open twice. | Q-115 | superseded by Q-115 | \
                 reliability | critical | test: fault-injection |\n\
                 | REQ-VAULT-7 | The vault shall open by a PIN. | Q-115 | in force; not met until \
                 M4.12 | reliability | critical | test: fault-injection |\n\
                 | REQ-VAULT-8 | The vault shall hold its seal. | Q-115 | in force | security | \
                 critical | test: partition |\n\
                 | REQ-CI-1 | The CI shall stop. | Q-115 | in force | reliability | minor | test: \
                 fault-injection |\n",
            ),
            (
                "docs/specification/tpm.md",
                "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
                 | --- | --- | --- | --- | --- | --- | --- |\n\
                 | REQ-TPM-1 | The signer shall refuse a TPM that does not answer. | Q-115 | in \
                 force | security | critical | test: fault-injection |\n",
            ),
            (
                TESTS,
                "#[cfg(test)]\nmod tests {\n    /// A vault cut short.\n    ///\n    \
                 /// Verifies: REQ-VAULT-1,\n    /// REQ-VAULT-2. Technique: partition,\n    \
                 /// fault-injection (a power cut). Oracle: x.\n    #[test]\n    \
                 fn a_cut_vault_opens() {}\n}\n",
            ),
            (
                "crates/atomos-vault/src/seal.rs",
                "proptest::proptest! {\n    /// Verifies: REQ-VAULT-3. Technique: property, \
                 fault-injection. Oracle: x.\n    #[test]\n    fn any_cut_opens(at in 0..9_usize) \
                 {}\n}\n",
            ),
            (
                "crates/atomos-vault/tests/cut/main.rs",
                "fn main() {\n    run(vec![Trial::test(\"cut\", cut)]);\n}\n\n\
                 /// Verifies: REQ-VAULT-4. Technique: fault-injection -- a write refused. \
                 Oracle: x.\nfn cut() {}\n",
            ),
            (
                "crates/atomos-tpm/src/client.rs",
                "#[cfg(test)]\nmod tests {\n    /// Verifies: REQ-TPM-1. Technique: \
                 fault-injection. Oracle: x.\n    #[tokio::test]\n    async fn \
                 a_tpm_that_does_not_answer_is_refused() {}\n}\n",
            ),
            (
                LIST,
                "# The requirements owed.\n# kind: exceptions\n# columns:\trequirement\twhy\n\
                 REQ-VAULT-5\tuntil: 2027-03-31\trow: M0.23\towes: a lost disk; why: no test \
                 loses a disk yet; meanwhile: nothing yet\n",
            ),
            ("crates/atomos-tpm/src/broken.rs", "fn f( {"),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::RULE;

    /// Verifies: REQ-CI-21. Technique: partition (a requirement no test
    /// traces, one traced with the technique in two words, one traced by
    /// a function that is no test, rows of the list used no more, rows
    /// that do not say what their test owes, why and what covers it
    /// meanwhile, a file that does not parse). Oracle: specification -- the
    /// rule's findings, each at its place.
    #[test]
    fn each_finding_says_where_and_why() {
        let said = |case: usize| -> Vec<String> {
            (RULE.check)(&RULE.breakers.all()[case].tree())
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        let owed = |id: &str| {
            format!(
                "docs/specification/vault.md:3:1: {id} names fault-injection among the \
                 techniques that verify it, and no test traces it with that technique: say \
                 `Verifies: <its id>. Technique: fault-injection.` on the test that injects its \
                 fault -- rule 6's word, hyphened --, or list it in ci/fault-injection-owed.tsv \
                 with its debt's until: and row: and the fault its test owes (C-SPEC-4)"
            )
        };
        assert_eq!(said(0), [owed("REQ-VAULT-1")]);
        assert_eq!(said(1), [owed("REQ-VAULT-1")]);
        assert_eq!(said(2), [owed("REQ-TPM-1")]);
        let gone = |line: usize, id: &str| {
            format!(
                "ci/fault-injection-owed.tsv:{line}:0: lists {id}, which is no requirement of \
                 the vault or the TPM in force and met, verified by fault-injection, that no \
                 test traces so: take the row out, the list only shrinks (C-SPEC-4)"
            )
        };
        assert_eq!(
            said(3),
            [
                gone(1, "REQ-VAULT-1"),
                gone(2, "REQ-VAULT-2"),
                gone(3, "REQ-VAULT-9")
            ]
        );
        let unexplained = |line: usize, id: &str| {
            format!(
                "ci/fault-injection-owed.tsv:{line}:0: lists {id} without saying what its test \
                 owes, why none injects it yet and what covers it meanwhile (Q-315): write \
                 `owes: ...; why: ...; meanwhile: ...` (C-SPEC-4)"
            )
        };
        assert_eq!(
            said(4),
            [
                unexplained(1, "REQ-VAULT-1"),
                unexplained(2, "REQ-VAULT-2"),
                unexplained(3, "REQ-VAULT-3"),
                unexplained(4, "REQ-VAULT-4")
            ]
        );
        let unread = (RULE.check)(&RULE.breakers.all()[5].tree());
        assert_eq!(
            unread
                .iter()
                .map(|finding| (finding.path.as_str(), finding.line))
                .collect::<Vec<_>>(),
            [("crates/atomos-vault/src/lib.rs", 0)]
        );
    }
}
