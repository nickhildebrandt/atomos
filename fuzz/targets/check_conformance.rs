// SPDX-License-Identifier: Apache-2.0

//! A file as the repository's rules read it (`atomos-conformance`, decision
//! 0200): a Rust source of the CI's own crates -- its bytes parsed as Rust,
//! its syntax tree visited by every rule, and a file that is no Rust the
//! rules can read a finding of its own -- a test of a crate's `tests/`, a
//! crate's manifest and the workspace's, the lists the rules read (the
//! gtk-rs macros, the hand-written errors, the string errors, the tests'
//! helpers, the ignore reasons, the oracle groups, the oracles' list of
//! packages and its lock list (C-ORACLES-1), the core paths, the
//! macros, the exceptions and names of §5d rules 10 to 19 and §10, the
//! crates' direction, the data's places and the text formats' readers),
//! the configuration's rulebook as
//! a book that numbers its rules (C-RULES-1), Cargo's configuration,
//! `ci/pauses.tsv` (C-TEST-44), `ci/polls.tsv` (C-CODE-44) and
//! `ci/test-durations.tsv` (C-TEST-35), read row by row, `ci/repairs.tsv`
//! and the book's table of the owner's acts, read as the grants of a
//! change of persistent state are held to them (C-STATE-1), and the
//! registry of generated files, held to the files it names (C-GENERATED-1),
//! the owner table and the two files it generates (§7a rule 17) with its
//! three ledgers of writers of standard error, senders of datagrams and
//! senders by the system call, the technology table and its debts, read row
//! by row as C-TECHNOLOGIES-1 reads them and the refusals they generate
//! written (CONTRIBUTING §4), the test kinds' table, a module's page, read
//! as CommonMark by the docs rules, the bench's scenarios, the table of
//! budgets, as C-BUDGETS-1 reads them, and the bench's pinned base, as
//! C-BENCH-2 reads it, the documentation's two entries and
//! a page, whose links are walked (C-DOCS-1), the register of technology
//! choices, read as its rule reads it (C-TECHNOLOGY-1) and as the upstream
//! watch does, each look's day read, and the roadmap -- a milestone's page
//! and the ledger of the shares done -- whose rows and shares its one
//! reader reads for the records' rule (C-RECORDS-1), and the questions,
//! whose rows' relations the records rule reads (§8), with their list of
//! unmarked rows, the pins' sources -- the toolchain's pin, the list of the
//! host's tools and Vale's installer -- with the file of the pins, held to
//! them row by row (C-PINS-1), and the threat model, whose rule reads it
//! with the roadmap (C-THREATS-1). The lists' rules
//! (C-LISTS-1, C-LISTS-2), which read a debt's row the same way, are rules
//! over a change, which `check_ci_lists` fuzzes. The same bytes stand as a
//! member's manifest, its crate root and its `raw` module, so that the
//! rules of decision 0286 read them too: the manifests' keys, a root's
//! attributes, a precondition's definition and its `SAFETY:` comments.
//! Whoever changes the checkout writes them.
//! Whatever they are, the rules answer with findings, each where
//! `atomos_conformance::placed` says a finding lies -- in a file of the
//! tree, at a place of its rule, or the absence, at no line, of a path
//! under its rule's places that the tree does not hold (D8): a docs rule's
//! page, a deps rule's manifest or `CONTRIBUTING.md` -- and never stop: read whole, and
//! read as stage 1 reads a change that touched the crate's source alone
//! (roadmap M0.213).
//!
//! Under AFL, which builds with `--cfg fuzzing`, proc-macro2 places every
//! token at the start of the file, so what the order rules make of a
//! token's place -- a blank line between two imports, a derive's column --
//! is not what they make of it in a run; their unit tests and properties
//! hold that, and this target that no input ends a rule.
//!
//! Checksums: none.

use std::collections::BTreeSet;

use atomos_conformance::{RULES, Scope, Tree, check, placed, technology_register};

/// The files the input is: each one the rules read.
const PATHS: [&str; 62] = [
    "crates/atomos-ci/src/fuzzed.rs",
    "crates/atomos-ci/tests/fuzzed.rs",
    "crates/atomos-ci/Cargo.toml",
    "Cargo.toml",
    "crates/atomos-fuzzed/Cargo.toml",
    "crates/atomos-fuzzed/src/lib.rs",
    "crates/atomos-fuzzed/src/raw.rs",
    "crates/atomos-ci/src/bench/scenario.rs",
    "ci/budgets.tsv",
    "ci/bench-base.tsv",
    "ci/gtk-macros.tsv",
    "ci/hand-written-errors.tsv",
    "ci/string-errors.tsv",
    "ci/test-helpers.tsv",
    "ci/test-bodies.tsv",
    "ci/ignore-reasons.tsv",
    "ci/oracles.tsv",
    "ci/oracles-asked.tsv",
    "ci/oracles/packages",
    "ci/oracles/packages.lock",
    "ci/core-paths.tsv",
    "docs/test-kinds.md",
    "ci/macros.tsv",
    "ci/long-files.tsv",
    "ci/temporary-code.tsv",
    "ci/own-binaries.tsv",
    "ci/foreign-words.tsv",
    "ci/parser-names.tsv",
    "ci/cross-block-modules.tsv",
    "ci/owners.tsv",
    "ci/stderr-writers.tsv",
    "ci/datagram-senders.tsv",
    "ci/raw-datagram-senders.tsv",
    "ci/technologies.tsv",
    "ci/technology-dependents.tsv",
    "clippy.toml",
    "deny.toml",
    "ci/text-readers.tsv",
    "docs/modules/fuzzed.md",
    ".cargo/config.toml",
    "ci/dependency-direction.tsv",
    "ci/data-places.tsv",
    "ci/pauses.tsv",
    "ci/polls.tsv",
    "ci/test-durations.tsv",
    "ci/repairs.tsv",
    "CONTRIBUTING.md",
    "ci/generated.tsv",
    "docs/README.md",
    "docs/fuzzed.md",
    "manual/src/SUMMARY.md",
    "docs/schema/rules.md",
    "docs/planning/performance.md",
    "docs/planning/roadmap/M0.md",
    "docs/planning/roadmap/done.tsv",
    "docs/QUESTIONS.md",
    "ci/questions-unmarked.tsv",
    "rust-toolchain.toml",
    "ci/tools.tsv",
    "ci/install-vale.sh",
    "ci/pins.tsv",
    "docs/threat-model.md",
];

/// One run: the input as each file of a tree, and every rule asked.
fn exercise(data: &[u8]) {
    let mut tree = Tree::new();
    for path in PATHS {
        tree.insert(path, data);
    }
    let touched = BTreeSet::from([PATHS[0].to_owned()]);
    let whole = check(RULES, &tree, Scope::Whole);
    for finding in whole
        .into_iter()
        .chain(check(RULES, &tree, Scope::Touched(&touched)))
    {
        // Every finding lies where its rule may say it (`placed`): in a
        // file of the input, at a place of its rule, or the absence of
        // what its rule reads (D8).
        assert!(
            RULES
                .iter()
                .filter(|rule| rule.id == finding.rule)
                .any(|rule| placed(rule, &tree, &finding)),
            "{finding}"
        );
    }
    // The register's looks, or why they could not be read: each look
    // lapses after the day it was looked at, and each reason names the
    // register.
    match technology_register::looks(tree.file(technology_register::REGISTER)) {
        Ok(looks) => {
            for look in looks {
                assert!(look.lapses() >= look.looked, "{look:?}");
            }
        }
        Err(unread) => {
            let said = atomos_error::said(&unread);
            assert!(said.starts_with(technology_register::REGISTER), "{said}");
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
