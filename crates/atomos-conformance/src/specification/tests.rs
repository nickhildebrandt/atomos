// SPDX-License-Identifier: Apache-2.0

//! The book's reader, cell by cell: what each form of a cell reads as.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use proptest::prelude::*;

use super::pages::{RULEBOOK, ears};
use super::rulebook::{self, is_rule};
use super::{
    KEPT_AREAS, Kept, README, Reference, Tree, Vocabulary, areas, is_requirement, references,
    requirements, tables,
};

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

/// Verifies: REQ-CI-69, REQ-CI-679, REQ-CI-71. Technique: partition. Oracle: specification.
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

/// Verifies: REQ-CI-6277. Technique: partition. Oracle: specification --
/// decision 0259 §6's floor of 2026-12-24 and §9, ISO/IEC 25010:2023
/// §3.6.2 (integrity a sub-characteristic of security).
///
/// The classes are a requirement's quality key -- security and its
/// sub-characteristics; the owner's `integrity`; safety; the rest -- and
/// its area: each of 0259 §9's list and of §6's floor and the book's own
/// of security; one whose code begins as a kept one's; a rule of the
/// desktop's rulebook; the rest -- each at a level.
#[test]
fn a_requirement_s_tests_are_never_left_out_by_its_quality_key_or_its_area() {
    let mut page = "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
                    | --- | --- | --- | --- | --- | --- | --- |\n"
        .to_owned();
    let mut wanted: Vec<(String, Option<Kept>)> = Vec::new();
    let mut row = |id: String, quality: &str, level: &str, kept: Option<Kept>| {
        writeln!(
            page,
            "| {id} | x | y | in force | {quality} | {level} | test |"
        )
        .expect("a string takes a row");
        wanted.push((id, kept));
    };
    for (number, quality, level, kept) in [
        (1, "security", "critical", Some(Kept::Security)),
        (2, "security.integrity", "major", Some(Kept::Security)),
        (3, "security.confidentiality", "minor", Some(Kept::Security)),
        (4, "integrity", "critical", Some(Kept::Integrity)),
        (5, "integrity", "major", Some(Kept::Integrity)),
        (6, "safety.fail-safe", "critical", None),
        (7, "reliability.faultlessness", "critical", None),
        (8, "functional", "minor", None),
    ] {
        row(format!("REQ-PDF-{number}"), quality, level, kept);
    }
    for area in KEPT_AREAS {
        let code = area.code;
        row(
            format!("REQ-{code}-1"),
            "reliability.recoverability",
            "critical",
            Some(Kept::Area(area)),
        );
        row(
            format!("REQ-{code}-2"),
            "functional.correctness",
            "minor",
            Some(Kept::Area(area)),
        );
        row(
            format!("REQ-{code}-3"),
            "security.authenticity",
            "major",
            Some(Kept::Security),
        );
    }
    // Areas whose codes begin as kept ones' do, and are none of them.
    row("REQ-NETLINK-1".to_owned(), "functional", "major", None);
    row("REQ-SIGNAL-1".to_owned(), "functional", "major", None);
    let mut tree = Tree::new();
    tree.insert("docs/specification/cases.md", page);
    tree.insert(
        rulebook::BOOK,
        "- **R1.1** A rule of function.\n\n  | Source | Status | Quality | Level | Verified by |\n  | --- | --- | --- | --- | --- |\n\
         \x20 | Q-1 | in force | functional | major | test: partition |\n\
         - **R1.2** A rule of integrity.\n\n  | Source | Status | Quality | Level | Verified by |\n  | --- | --- | --- | --- | --- |\n\
         \x20 | Q-1 | in force | integrity | critical | test: property |\n",
    );
    wanted.push(("R1.1".to_owned(), None));
    wanted.push(("R1.2".to_owned(), Some(Kept::Integrity)));
    let said: Vec<(String, Option<Kept>)> = requirements(&tree)
        .into_iter()
        .map(|found| {
            let kept = found.kept();
            (found.id, kept)
        })
        .collect();
    assert_eq!(said, wanted);
}

/// Verifies: REQ-CI-6277. Technique: partition over the reasons
/// a requirement's tests are never left out. Oracle: specification --
/// each reason said with its source, decision 0259's section or ISO/IEC
/// 25010:2023's clause.
#[test]
fn why_a_requirement_s_tests_are_never_left_out_is_said_with_its_source() {
    let boot = KEPT_AREAS
        .iter()
        .find(|area| area.code == "BOOT")
        .expect("boot is kept");
    let traffic = KEPT_AREAS
        .iter()
        .find(|area| area.code == "NET")
        .expect("traffic is kept");
    for (kept, said) in [
        (Kept::Security, "whose quality characteristic is security"),
        (
            Kept::Integrity,
            "whose quality key is `integrity`, security's integrity (ISO/IEC 25010:2023 §3.6.2)",
        ),
        (
            Kept::Area(boot),
            "a requirement of boot, whose tests are never left out (decision 0259 §9)",
        ),
        (
            Kept::Area(traffic),
            "a requirement of traffic, whose tests are never left out (decision 0259 §6's floor, \
             its traffic read as networking)",
        ),
    ] {
        assert_eq!(kept.to_string(), said);
    }
}

/// Verifies: REQ-CI-6277. Technique: a test of the repository
/// itself. Oracle: specification -- the README's table of areas: every
/// area whose tests are never left out is one the book registers, each
/// once.
#[test]
fn every_area_never_left_out_is_one_the_book_registers() {
    let readme = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/specification/README.md"
    ))
    .expect("the book's README");
    let mut tree = Tree::new();
    tree.insert(README, readme);
    let (registered, _) = areas(&tree, "C-SPEC-1");
    let codes: BTreeSet<&str> = KEPT_AREAS.iter().map(|area| area.code).collect();
    assert_eq!(codes.len(), KEPT_AREAS.len());
    for code in codes {
        assert!(
            registered.contains_key(code),
            "{code} is no area of {README}"
        );
    }
}

/// Verifies: REQ-CI-69. Technique: partition. Oracle: specification.
///
/// The requirements the traceability check reads are every row of rule
/// 1's table on a page, with its level, whether it is in force -- in
/// force, not met yet, or in force until a row supersedes it -- and the
/// techniques of its verification's `test:` clauses; the README and the
/// inventory hold none.
#[test]
fn the_requirements_are_the_rows_of_the_pages() {
    let header = "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n| --- | --- | --- | --- | --- | --- | --- |\n";
    let mut tree = Tree::new();
    tree.insert(
        "docs/specification/vault.md",
        format!("{header}| REQ-VAULT-1 | x | y | in force | security | critical | test: partition, fault-injection; inspection: the review, its test: none; test: property |\n| REQ-VAULT-2 | x | y | superseded by Q-1 | security | minor |\n| REQ-VAULT-3 | x | y | in force; not met until M8.30 | security | major |\n| REQ-VAULT-4 | x | y | in force until M24.29; then superseded by Q-2 | security | minor |\n| not an id | x |\n"),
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
            ("REQ-VAULT-3", 5, "major", true),
            ("REQ-VAULT-4", 6, "minor", true)
        ]
    );
    assert_eq!(read[0].path, "docs/specification/vault.md");
    let carried: Vec<Option<&str>> = read.iter().map(|found| found.carrier.as_deref()).collect();
    assert_eq!(carried, [None, None, Some("M8.30"), None]);
    let designed: Vec<Vec<&str>> = read
        .iter()
        .map(|found| found.techniques.iter().map(String::as_str).collect())
        .collect();
    assert_eq!(
        designed,
        [
            vec!["partition", "fault-injection", "property"],
            vec![],
            vec![],
            vec![]
        ]
    );
}

/// Verifies: REQ-CI-680. Technique: partition. Oracle: specification.
///
/// A rule's id -- `R`, a section's number, a dot and the rule's -- is read
/// from a cell as a requirement of the one registry, as a page's id is; a
/// word of another form is no id, nor is a number of either registry
/// written with a leading zero.
#[test]
fn a_rule_s_id_is_read_as_a_requirement_of_the_one_registry() {
    assert_eq!(
        references("R22.9 and R16.3; REQ-CI-8"),
        [
            Reference::Requirement("R22.9".to_owned()),
            Reference::Requirement("R16.3".to_owned()),
            Reference::Requirement("REQ-CI-8".to_owned()),
        ]
    );
    for word in ["R1.1", "R22.35", "R10.30"] {
        assert!(is_rule(word), "{word}");
    }
    for word in [
        "R1", "R1.", "R.1", "Rx.1", "R1.1a", "r1.1", "R1.1.2", "1.1", "R016.3", "R16.03", "R0.1",
    ] {
        assert!(!is_rule(word), "{word}");
    }
    for word in ["REQ-CI-8", "REQ-CI-80", "REQ-TIME-102"] {
        assert!(is_requirement(word), "{word}");
    }
    for word in ["REQ-CI-08", "REQ-CI-0", "REQ-ci-8", "REQ-CI-", "REQ--8"] {
        assert!(!is_requirement(word), "{word}");
    }
}

/// Verifies: REQ-CI-680. Technique: partition. Oracle: specification.
///
/// A rule is the item a line `- **R<section>.<n>**` begins, and its record
/// each table of the record's header after it, before the next rule and
/// every other line at the margin that is neither blank nor a table's --
/// a heading, a paragraph, another item --, indented in the item or not, with a separator or
/// without; a record after a heading stands beside no rule, a table of
/// another header is the rule's own text, a rule's id may lead its title in
/// the bold, and a line of another form begins no rule.
#[test]
fn a_rule_s_record_is_each_table_of_its_header_within_its_item() {
    let text = "# Rules\n\n| Source | Status | Quality | Level | Verified by |\n| --- | --- | --- | --- | --- |\n| a | b | c | d | e |\n\n\
                ## 1. Apps\n\n- **R1.1** One crate,\n  - a model.\n\n  | Source | Status | Quality | Level | Verified by |\n  | --- | --- | --- | --- | --- |\n  | a | b | c | d | e |\n\n\
                - **R1.2** Two records.\n\n| Key | Meaning |\n| --- | --- |\n\n| Source | Status | Quality | Level | Verified by |\n| f | g | h | i | j |\n\n\
                | Source | Status | Quality | Level | Verified by |\n| --- | --- | --- | --- | --- |\n\n\
                - **R1.3 A titled rule**: none.\n- **Rx.4** No rule.\n- R1.5 no rule either.\n\n## 2. Next\n\n\
                | Source | Status | Quality | Level | Verified by |\n| --- | --- | --- | --- | --- |\n\n\
                - **R2.1** A rule a paragraph ends.\n\nA paragraph at the margin.\n\n\
                | Source | Status | Quality | Level | Verified by |\n| --- | --- | --- | --- | --- |\n";
    let read = rulebook::read(text);
    let rules: Vec<(&str, usize, Vec<usize>)> = read
        .rules
        .iter()
        .map(|rule| {
            (
                rule.id,
                rule.line,
                rule.records.iter().map(|table| table.header.line).collect(),
            )
        })
        .collect();
    assert_eq!(
        rules,
        [
            ("R1.1", 9, vec![12]),
            ("R1.2", 16, vec![21, 24]),
            ("R1.3", 27, vec![]),
            ("R2.1", 36, vec![]),
        ]
    );
    assert!(read.rules[0].records[0].separated && !read.rules[1].records[0].separated);
    assert_eq!(read.rules[0].records[0].rows[0].cells[4].text, "e");
    let strays: Vec<usize> = read.strays.iter().map(|table| table.header.line).collect();
    assert_eq!(strays, [3, 33, 40]);
    let empty = rulebook::read("");
    assert!(empty.rules.is_empty() && empty.strays.is_empty());
}

/// Verifies: REQ-CI-680. Technique: partition. Oracle: specification.
///
/// The requirements the traceability check reads are the pages' rows and
/// then the rulebook's rules, each rule with its record's source, status
/// and level, and a rule with no record with none, in force or not.
#[test]
fn the_rulebook_s_rules_are_requirements_with_their_records() {
    let mut tree = Tree::new();
    tree.insert(
        "docs/specification/vault.md",
        "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n| --- | --- | --- | --- | --- | --- | --- |\n\
         | REQ-VAULT-1 | x | Q-1 | in force | security | critical | test: partition |\n",
    );
    tree.insert(
        rulebook::BOOK,
        "- **R16.3** Budgets.\n\n  | Source | Status | Quality | Level | Verified by |\n  | --- | --- | --- | --- | --- |\n\
         \x20 | ESC-2 | in force; not met until M0.142 | performance | major | test: boundary |\n\
         - **R22.1** No unsafe.\n\n  | Source | Status | Quality | Level | Verified by |\n  | --- | --- | --- | --- | --- |\n\
         \x20 | Q-2 | superseded by Q-3 | maintainability | minor | analysis: lint |\n\
         - **R22.2** No record.\n",
    );
    let read = requirements(&tree);
    let said: Vec<String> = read
        .iter()
        .map(|found| {
            format!(
                "{} {}:{} level {:?} in force {} carrier {:?} source {:?}",
                found.id,
                found.path,
                found.line,
                found.level,
                found.in_force,
                found.carrier,
                found.source
            )
        })
        .collect();
    assert_eq!(
        said,
        [
            "REQ-VAULT-1 docs/specification/vault.md:3 level \"critical\" in force true carrier None source \"Q-1\"",
            "R16.3 docs/desktop/rules.md:1 level \"major\" in force true carrier Some(\"M0.142\") source \"ESC-2\"",
            "R22.1 docs/desktop/rules.md:6 level \"minor\" in force false carrier None source \"Q-2\"",
            "R22.2 docs/desktop/rules.md:11 level \"\" in force false carrier None source \"\"",
        ]
    );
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

    /// Verifies: REQ-CI-69, REQ-CI-679, REQ-CI-71. Technique: property. Oracle: invariant.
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
    /// Verifies: REQ-CI-679. Technique: property. Oracle: invariant.
    ///
    /// Over generated books -- requirements and rules each citing a set of
    /// five sources -- an inventory whose every row yields exactly the
    /// requirements that cite it, and why it yields none where none does,
    /// keeps §7a rule 2; one requirement left out of a row its Source
    /// names, or one yielded by a row its Source does not name, is found
    /// exactly once, at that row (the inventory's yields the converse of the
    /// book's Sources).
    #[test]
    fn the_inventory_yields_the_converse_of_the_book_s_sources(
        cites in proptest::collection::vec(proptest::collection::btree_set(0usize..5, 1..4), 1..8),
        rules in proptest::collection::vec(proptest::collection::btree_set(0usize..5, 1..4), 0..4),
        fault in 0usize..64,
    ) {
        let source = |index: usize| format!("Q-{}", 101 + index);
        let mut page = String::from(
            "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n| --- | --- | --- | --- | --- | --- | --- |\n",
        );
        let mut yields: Vec<Vec<String>> = vec![Vec::new(); 5];
        for (number, cited) in cites.iter().enumerate() {
            let id = format!("REQ-VAULT-{}", number + 1);
            let named: Vec<String> = cited.iter().map(|index| source(*index)).collect();
            let _ = writeln!(page, "| {id} | The vault shall hold. | {} | in force | security | major | test: partition |", named.join("; "));
            for index in cited {
                yields[*index].push(id.clone());
            }
        }
        let mut book = String::from("## 1. Apps\n\n");
        for (number, cited) in rules.iter().enumerate() {
            let id = format!("R1.{}", number + 1);
            let named: Vec<String> = cited.iter().map(|index| source(*index)).collect();
            let _ = write!(book, "- **{id}** A rule.\n\n  | Source | Status | Quality | Level | Verified by |\n  | --- | --- | --- | --- | --- |\n  | {} | in force | security | minor | test: partition |\n", named.join("; "));
            for index in cited {
                yields[*index].push(id.clone());
            }
        }
        let inventory = |yields: &[Vec<String>]| {
            let mut text = String::from("| Source | Newest amendment | Status | Yields |\n| --- | --- | --- | --- |\n");
            for (index, ids) in yields.iter().enumerate() {
                let cell = if ids.is_empty() { "none: a study".to_owned() } else { ids.join(", ") };
                let _ = writeln!(text, "| {} | - | in force | {cell} |", source(index));
            }
            text
        };
        let tree = |yields: &[Vec<String>]| {
            let mut tree = Tree::new();
            tree.insert("CONTRIBUTING.md", RULEBOOK);
            tree.insert("docs/QUESTIONS.md", "| Q-101 | a |\n| Q-102 | b |\n| Q-103 | c |\n| Q-104 | d |\n| Q-105 | e |\n");
            tree.insert("docs/specification/vault.md", page.clone());
            tree.insert(rulebook::BOOK, book.clone());
            tree.insert("docs/specification/sources.md", inventory(yields));
            tree
        };
        prop_assert_eq!((super::sources::RULE.check)(&tree(&yields)), []);
        // One fault: a requirement or rule left out of a row that it names,
        // or one given to a row it does not name.
        let all: Vec<(usize, String)> = yields
            .iter()
            .enumerate()
            .flat_map(|(index, ids)| ids.iter().map(move |id| (index, id.clone())))
            .collect();
        let mut broken = yields.clone();
        let (row, wanted) = if fault % 2 == 0 {
            let (index, id) = &all[fault / 2 % all.len()];
            broken[*index].retain(|other| other != id);
            (*index, format!("yields no {id}"))
        } else {
            // A first requirement cites three sources at most of five.
            let index = (0..5).find(|index| !cites[0].contains(index)).unwrap_or_default();
            broken[index].push("REQ-VAULT-1".to_owned());
            (index, "yields REQ-VAULT-1, whose Source does not name".to_owned())
        };
        let findings = (super::sources::RULE.check)(&tree(&broken));
        prop_assert_eq!(findings.len(), 1, "{:?}", findings);
        prop_assert_eq!(findings[0].line, row + 3, "{:?}", findings);
        prop_assert!(findings[0].message.starts_with(&wanted), "{:?}", findings);
    }
}

/// A tree whose README holds a table of levels of `rows`, below a table
/// of another header whose rows name levels too.
fn levelled(rows: &str) -> Tree {
    let mut tree = Tree::new();
    tree.insert(
        "docs/specification/README.md",
        format!(
            "# The specification\n\n| Code | Level |\n| --- | --- |\n| crates/atomos-tui/ | critical |\n\n\
             | Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n{rows}"
        ),
    );
    tree
}

/// Verifies: REQ-CI-425, REQ-CI-441. Technique: partition -- a file of
/// its own row, below a directory's row, below two nested directories'
/// rows, beside a row of a longer name that does not hold it, and below
/// no row; a row whose level is no word of rule 10, a row of no path, a
/// row of one cell, a table of another header and a second table of the
/// header, which rule 10 does not judge; no README, and a README with no
/// table of levels. Oracle: CONTRIBUTING section 7a rule 10, "the
/// longest path that holds a file decides its level".
#[test]
fn a_file_takes_the_level_of_the_longest_row_that_holds_it() {
    use super::{Level, Levels};
    let levels = Levels::read(&levelled(concat!(
        "| crates/atomos-vault/ | major | Q-115 | the crate |\n",
        "| crates/atomos-vault/src/seal.rs | critical | REQ-VAULT-1 | the seal |\n",
        "| crates/atomos-vault/src/wire/ | critical | Q-115 | the wire |\n",
        "| crates/atomos-vault/src/wire/text/ | minor | Q-115 | its words |\n",
        "| crates/atomos-vault/src/seal.rs.d/ | minor | Q-115 | a longer name |\n",
        "| crates/atomos-cache/ | high | Q-115 | no level |\n",
        "| ci/ | critical | Q-115 | the shell checks |\n",
        "|  | critical | Q-115 | no path |\n",
        "| crates/atomos-dns/ |\n",
        "\n| Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n",
        "| crates/atomos-net/ | critical | Q-115 | a second table |\n",
    )));
    for (path, level) in [
        ("crates/atomos-vault/src/seal.rs", Some(Level::Critical)),
        ("crates/atomos-vault/src/lib.rs", Some(Level::Major)),
        ("crates/atomos-vault/src/wire/mod.rs", Some(Level::Critical)),
        (
            "crates/atomos-vault/src/wire/text/words.rs",
            Some(Level::Minor),
        ),
        ("crates/atomos-vault/src/seal.rs.d/x.rs", Some(Level::Minor)),
        ("crates/atomos-vault-model/src/lib.rs", None),
        ("crates/atomos-cache/src/lib.rs", None),
        ("crates/atomos-tui/src/lib.rs", None),
        ("crates/atomos-dns/src/lib.rs", None),
        ("crates/atomos-net/src/lib.rs", None),
        ("ci/legacy.sh", Some(Level::Critical)),
        ("seal.rs", None),
        ("", None),
    ] {
        assert_eq!(levels.of(path), level, "{path}");
    }
    // The row that decides: the module the file is held as.
    assert_eq!(
        levels.row("crates/atomos-vault/src/wire/mod.rs"),
        Some(("crates/atomos-vault/src/wire/", Level::Critical))
    );
    assert_eq!(
        levels.row("crates/atomos-vault/src/seal.rs"),
        Some(("crates/atomos-vault/src/seal.rs", Level::Critical))
    );
    assert_eq!(
        levels.row("crates/atomos-vault/src/lib.rs"),
        Some(("crates/atomos-vault/", Level::Major))
    );
    assert_eq!(levels.row("crates/atomos-cache/src/lib.rs"), None);
    assert!(!levels.is_empty());
    assert_eq!(Levels::read(&Tree::new()), Levels::default());
    assert!(Levels::read(&Tree::new()).is_empty());
    assert!(Levels::read(&levelled("")).is_empty());
    // A README with no table of levels levels nothing.
    let mut untabled = Tree::new();
    untabled.insert("docs/specification/README.md", "# The specification\n");
    assert!(Levels::read(&untabled).is_empty());
    assert_eq!(Levels::read(&levelled("")).of("ci/legacy.sh"), None);
}

/// Verifies: REQ-CI-425, REQ-CI-441. Technique: partition of the words a
/// level cell may hold. Oracle: CONTRIBUTING section 7a rule 10, its
/// three levels ranked critical above major above minor.
#[test]
fn every_word_of_rule_ten_reads_as_its_level_and_no_other_word_does() {
    use super::Level;
    let read: Vec<Option<Level>> = super::pages::LEVELS
        .iter()
        .map(|word| Level::read(word))
        .collect();
    assert_eq!(
        read,
        [
            Some(Level::Critical),
            Some(Level::Major),
            Some(Level::Minor)
        ]
    );
    for level in [Level::Critical, Level::Major, Level::Minor] {
        assert_eq!(Level::read(level.word()), Some(level));
    }
    for word in ["Critical", "high", "", " major", "minor "] {
        assert_eq!(Level::read(word), None, "{word:?}");
    }
    assert!(Level::Critical > Level::Major && Level::Major > Level::Minor);
}
