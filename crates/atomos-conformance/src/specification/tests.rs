// SPDX-License-Identifier: Apache-2.0

//! The book's reader, cell by cell: what each form of a cell reads as.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use proptest::prelude::*;

use super::pages::{RULEBOOK, ears};
use super::{Reference, Tree, Vocabulary, references, requirements, tables};

/// Verifies: REQ-CI-69. Technique: partition. Oracle: specification.
///
/// One sentence of each of EARS's five patterns, ubiquitous ones of any
/// system's name, and a combination keeps
/// the form; one of each way to leave it is told why (Mavin et al., RE
/// 2009; §7a rule 1).
#[test]
fn a_requirement_is_one_sentence_in_one_of_ears_s_patterns() {
    for kept in [
        "The vault shall refuse a changed line.",
        "When the vault opens, the keyring shall hold its keys.",
        "While the machine runs, the vault shall stay sealed.",
        "If a line is changed, then the vault shall refuse to open.",
        "Where a TPM is included, the vault shall seal to it.",
        "While the vault is open, when a key is asked, the keyring shall answer.",
        "When a key is asked, if the vault is sealed, then the keyring shall refuse it.",
        "Every vault shall hold its seal's line last.",
        "`atomos-init` shall mount the root read-only.",
        "When a stage passed on a tree, one of the same base, the CI shall keep its verdict.",
        "Every signature atomos makes (manifests, releases and statements) shall be checked.",
        "The commands (`validate`, `build`, `test`) shall refuse it.",
        "Every mechanism -- XDP, nftables or both, measured -- shall be one.",
    ] {
        assert_eq!(ears(kept), None, "{kept}");
    }
    for (broken, why) in [
        (
            "The vault shall refuse a changed line",
            "ends with no full stop",
        ),
        (
            "The vault shall refuse. It shall say why.",
            "holds more than one sentence",
        ),
        (
            "Vault must refuse a changed line.",
            "says nothing the system shall do",
        ),
        (
            "Once the vault opens, the keyring shall hold its keys.",
            "begins with no pattern of EARS",
        ),
        (
            "The vault refuses a changed line.",
            "says nothing the system shall do",
        ),
        (
            "If a line is changed the vault shall refuse.",
            "states an unwanted behaviour",
        ),
        (
            "When a key is asked, if it is sealed the keyring shall refuse.",
            "states an unwanted behaviour",
        ),
        (
            "When a key is asked keyring shall answer it.",
            "names no system",
        ),
        (
            "Right after `/proc` is mounted, atomos-init shall set the panic timeout.",
            "begins with no pattern of EARS",
        ),
        (
            "When a key is asked, while the vault is open the keyring shall answer.",
            "names no system",
        ),
    ] {
        assert!(
            ears(broken).is_some_and(|said| said.starts_with(why)),
            "{broken}: {:?}",
            ears(broken)
        );
    }
}

/// Verifies: REQ-CI-69. Technique: partition. Oracle: specification.
///
/// Every kind of reference a cell may make is read as that kind, a link to
/// the web as none, and a link's path from the book's directory.
#[test]
fn each_kind_of_reference_is_read_from_a_cell() {
    let found = references(
        "[0019](../decisions/0019-a.md#x), amended by [the record](../measurements/0182-b.md); \
         Q-115; M4.77; ESC-2; REQ-CI-8; derived from REQ-VAULT-12, `crates/atomos-vault/src/`; \
         CONTRIBUTING §7a; CONTRIBUTING §12 \"Two directives, decided\"; decided.md \"Round 14\"; \
         [the web](https://example.org/); [x](../../../outside.md); [here](./vault.md); \
         [records](../decisions/); Q-; M4; REQ-ci-1; §5d alone",
    );
    assert_eq!(
        found,
        [
            Reference::Record {
                number: "0019".to_owned(),
                path: "docs/decisions/0019-a.md".to_owned()
            },
            Reference::Link("docs/measurements/0182-b.md".to_owned()),
            Reference::Link("../../../outside.md".to_owned()),
            Reference::Link("docs/specification/vault.md".to_owned()),
            Reference::Link("docs/decisions/".to_owned()),
            Reference::Section {
                section: "§7a".to_owned(),
                title: None
            },
            Reference::Section {
                section: "§12".to_owned(),
                title: Some("Two directives, decided".to_owned())
            },
            Reference::Decided("Round 14".to_owned()),
            Reference::Question("Q-115".to_owned()),
            Reference::Row("M4.77".to_owned()),
            Reference::Escape("ESC-2".to_owned()),
            Reference::Requirement("REQ-CI-8".to_owned()),
            Reference::Requirement("REQ-VAULT-12".to_owned()),
            Reference::Path("crates/atomos-vault/src/".to_owned()),
        ]
    );
    let said: Vec<String> = found.iter().map(Reference::said).collect();
    assert_eq!(said[0], "[0019](docs/decisions/0019-a.md)");
    assert_eq!(said[6], "CONTRIBUTING §12 \"Two directives, decided\"");
    assert_eq!(said[7], "decided.md \"Round 14\"");
    assert_eq!(references("[unclosed (no link) and [a]b"), []);
}

/// Verifies: REQ-CI-69, REQ-CI-70, REQ-CI-71. Technique: partition. Oracle: specification.
///
/// Each kind of reference resolves where the repository holds what it
/// names, and does not where it holds nothing of that name.
#[test]
fn each_kind_of_reference_resolves_where_the_repository_holds_it() {
    let mut tree = Tree::new();
    tree.insert("docs/decisions/0019-the-vault.md", "");
    tree.insert("docs/QUESTIONS.md", "| Q-115 | x |\n");
    tree.insert("docs/planning/decided.md", "## Round 14 -- answered\n");
    tree.insert("docs/planning/roadmap.md", "| M4.12 | x |\n");
    tree.insert(
        "CONTRIBUTING.md",
        "## §7a The test strategy\n\n### The trace\n",
    );
    // The ledger's entry ESC-2, and ESC-3 in the first column of a table
    // that is not its entries': an escape is an entry, as the ledger's one
    // reader reads it.
    let columns = crate::escapes::ENTRIES;
    let ledger = format!(
        "| ESC-3 | x |\n| --- | --- |\n\n| {} |\n|{}\n| ESC-2 |{}\n",
        columns.join(" | "),
        " --- |".repeat(columns.len()),
        " a |".repeat(columns.len() - 1)
    );
    tree.insert(crate::escapes::LEDGER, ledger);
    tree.insert_link("docs/linked.md");
    let index = super::Index::new(&tree, BTreeSet::from(["REQ-CI-8".to_owned()]));
    let resolved = |cell: &str| {
        references(cell)
            .iter()
            .map(|found| index.resolves(found))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        resolved(
            "[0019](../decisions/0019-the-vault.md); Q-115; decided.md \"Round 14\"; M4.12; \
             CONTRIBUTING §7a \"The trace\"; ESC-2; REQ-CI-8; `docs/linked.md`; `docs/decisions/`; [x](../linked.md); \
             CONTRIBUTING §7a.1"
        ),
        [true; 11]
    );
    assert_eq!(
        resolved(
            "[0019](../decisions/0020-the-vault.md); [0021](../decisions/0019-the-vault.md); Q-116; \
             decided.md \"Round 15\"; decided.md \"\"; M4.13; CONTRIBUTING §7b; CONTRIBUTING §7a \"The tests\"; \
             ESC-3; REQ-CI-9; `docs/gone.md`; `docs/nowhere/`; decided.md \"Round 1\"; CONTRIBUTING §7b.1; \
             CONTRIBUTING §7a.x"
        ),
        [false; 15]
    );
    assert_eq!(
        index.unresolved("Q-115 and Q-116").as_deref(),
        Some("names what the repository does not hold: Q-116")
    );
    assert!(
        index
            .unresolved("the owner")
            .is_some_and(|said| said.starts_with("names no record"))
    );
    assert_eq!(index.unresolved("Q-115"), None);
    // An id the ledger never gives names no escape: ESC-01's leading
    // nought.
    assert_eq!(references("ESC-01"), Vec::<Reference>::new());
    assert_eq!(references("ESC-2"), [Reference::Escape("ESC-2".to_owned())]);
}

/// Verifies: REQ-CI-69. Technique: partition. Oracle: specification.
///
/// The words a cell may hold are CONTRIBUTING's: the repository's own §7a
/// gives rule 1's example keys and rule 6's twelve techniques.
#[test]
fn the_vocabulary_is_contributing_s_own_tables() {
    let vocabulary = Vocabulary::read(include_str!("../../../../CONTRIBUTING.md"));
    for key in [
        "security.integrity",
        "performance.resource-utilisation",
        "functional",
        "reliability.fault-tolerance",
        "interaction.operability",
        "maintainability.analysability",
        "reproducibility",
    ] {
        assert!(vocabulary.qualities.contains(key), "{key}");
    }
    assert!(
        !vocabulary
            .qualities
            .contains("performance.time-behaviour.time-behaviour")
    );
    // The interaction capability's keys are the `interaction` row's list
    // and nothing else: inclusivity has no row of its own (decision 0393
    // point 2), and the keyboard and the names tests find a control by
    // are that row's, for a window.
    assert_eq!(
        vocabulary
            .qualities
            .iter()
            .filter(|key| key.starts_with("interaction"))
            .map(String::as_str)
            .collect::<Vec<_>>(),
        [
            "interaction",
            "interaction.appropriateness-recognisability",
            "interaction.learnability",
            "interaction.operability",
            "interaction.self-descriptiveness",
            "interaction.user-assistance",
            "interaction.user-engagement",
            "interaction.user-error-protection",
        ]
    );
    assert_eq!(vocabulary.techniques.len(), 12);
    assert!(vocabulary.techniques.contains("fault-injection"));
    let cases = Vocabulary::read(RULEBOOK);
    assert!(cases.is_whole());
    assert!(
        cases.qualities.contains("security.confidentiality")
            && cases.qualities.contains("performance.capacity")
    );
    assert!(!Vocabulary::read("| Key | Quality |\n| --- | --- |\n| `a` |\n").is_whole());
}

/// Verifies: REQ-CI-69. Technique: partition. Oracle: specification.
///
/// A table is a header, a separator of dashes with or without alignment,
/// and rows; each cell knows its column.
#[test]
fn a_table_is_read_with_each_cell_s_column() {
    let text = "prose\n| A | B |\n|:--| --: |\n| one |  two |\n\n| C |\n| x |\n|\n";
    let read = tables(text);
    assert_eq!(read.len(), 2);
    assert!(read[0].is(&["A", "B"]) && !read[0].is(&["A"]));
    assert_eq!(read[0].rows[0].line, 4);
    assert_eq!(
        read[0].rows[0]
            .cells
            .iter()
            .map(|cell| (cell.column, cell.text))
            .collect::<Vec<_>>(),
        [(3, "one"), (10, "two")]
    );
    assert!(!read[1].separated && !read[1].is(&["C"]));
    assert_eq!(read[1].rows.len(), 2);
}

/// Verifies: REQ-CI-69. Technique: partition. Oracle: specification.
///
/// The requirements the traceability check reads are every row of rule
/// 1's table on a page, with its level and whether it is in force; the
/// README and the inventory hold none.
#[test]
fn the_requirements_are_the_rows_of_the_pages() {
    let header = "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n| --- | --- | --- | --- | --- | --- | --- |\n";
    let mut tree = Tree::new();
    tree.insert(
        "docs/specification/vault.md",
        format!("{header}| REQ-VAULT-1 | x | y | in force | security | critical | test: partition |\n| REQ-VAULT-2 | x | y | superseded by Q-1 | security | minor |\n| REQ-VAULT-3 | x | y | in force; not met until M8.30 | security | major |\n| not an id | x |\n"),
    );
    tree.insert(
        "docs/specification/README.md",
        format!("{header}| REQ-X-1 | x |\n"),
    );
    tree.insert(
        "docs/specification/sources.md",
        format!("{header}| REQ-X-2 | x |\n"),
    );
    tree.insert(
        "docs/specification/nested/page.md",
        format!("{header}| REQ-X-3 | x |\n"),
    );
    let read = requirements(&tree);
    let said: Vec<(&str, usize, &str, bool)> = read
        .iter()
        .map(|found| {
            (
                found.id.as_str(),
                found.line,
                found.level.as_str(),
                found.in_force,
            )
        })
        .collect();
    assert_eq!(
        said,
        [
            ("REQ-VAULT-1", 3, "critical", true),
            ("REQ-VAULT-2", 4, "minor", false),
            ("REQ-VAULT-3", 5, "major", true)
        ]
    );
    assert_eq!(read[0].path, "docs/specification/vault.md");
    let carried: Vec<Option<&str>> = read.iter().map(|found| found.carrier.as_deref()).collect();
    assert_eq!(carried, [None, None, Some("M8.30")]);
}

/// A page of `ids`, each in a sound row.
fn page(ids: &[u8]) -> String {
    let mut page = String::from(
        "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n| --- | --- | --- | --- | --- | --- | --- |\n",
    );
    for id in ids {
        let _ = writeln!(
            page,
            "| REQ-VAULT-{id} | The vault shall hold. | Q-115 | in force | security | major | test: partition |"
        );
    }
    page
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-CI-69. Technique: property. Oracle: invariant.
    ///
    /// Over two pages of generated ids, an id given twice -- on one page or
    /// on two -- is found exactly where it is given again, and nothing else
    /// is but an id on the page of another area: an id is given once
    /// across the book, and since a superseded requirement keeps its row, a
    /// number once given is never given again (§7a rule 1).
    #[test]
    fn an_id_is_found_exactly_where_it_is_given_again(
        first in proptest::collection::vec(1u8..12, 0..8),
        second in proptest::collection::vec(1u8..12, 0..8),
        foreign in proptest::collection::vec(1u8..12, 0..4),
    ) {
        let mut tree = Tree::new();
        tree.insert("CONTRIBUTING.md", RULEBOOK);
        tree.insert("docs/QUESTIONS.md", "| Q-115 | x |\n");
        tree.insert(
            "docs/specification/README.md",
            "| Code | Area | Ids | Page | Crates and modules |\n| --- | --- | --- | --- | --- |\n\
             | VAULT | the vault | `REQ-VAULT-<n>` | [a.md](a.md) | |\n| SEAL | the seal | `REQ-SEAL-<n>` | [b.md](b.md) | |\n",
        );
        tree.insert("docs/specification/a.md", page(&first));
        // The second page: its own ids, then the first area's ids written
        // on it, which may be the first page's again.
        let mut second_page = page(&second).replace("REQ-VAULT-", "REQ-SEAL-");
        for row in page(&foreign).lines().skip(2) {
            second_page.push_str(row);
            second_page.push('\n');
        }
        tree.insert("docs/specification/b.md", second_page);
        let findings = (super::pages::RULE.check)(&tree);
        let again = |ids: &[u8]| {
            let mut seen = BTreeSet::new();
            ids.iter().filter(|id| !seen.insert(**id)).count()
        };
        let across: Vec<u8> = first.iter().chain(&foreign).copied().collect();
        let twice = findings.iter().filter(|finding| finding.message.contains("already")).count();
        let elsewhere = findings.iter().filter(|finding| finding.message.contains("no id of this page")).count();
        prop_assert_eq!(twice, again(&across) + again(&second), "{:?}", findings);
        prop_assert_eq!(elsewhere, foreign.len(), "{:?}", findings);
        prop_assert_eq!(findings.len(), twice + elsewhere, "{:?}", findings);
    }

    /// Verifies: REQ-CI-69, REQ-CI-70, REQ-CI-71. Technique: property. Oracle: invariant.
    ///
    /// Whatever a page, a README and an inventory hold, the book's rules
    /// answer with findings in the book, and never stop.
    #[test]
    fn any_book_is_read_without_a_panic(
        readme in "(\\|[ -~]{0,30}\n){0,6}",
        written in "(\\|[ -~\u{a7}]{0,60}\n){0,8}",
        inventory in "(\\|[ -~]{0,40}\n){0,6}",
    ) {
        let mut tree = Tree::new();
        tree.insert("docs/specification/README.md", readme);
        tree.insert("docs/specification/page.md", written);
        tree.insert("docs/specification/sources.md", inventory);
        for rule in [super::pages::RULE, super::sources::RULE, super::levels::RULE] {
            for finding in (rule.check)(&tree) {
                prop_assert!(
                    finding.path.starts_with("docs/specification/") || finding.path == "CONTRIBUTING.md",
                    "{}", finding
                );
            }
        }
    }
}
