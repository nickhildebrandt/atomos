// SPDX-License-Identifier: Apache-2.0

//! The project's `language`, described in its help's words wherever the
//! tree describes it by hand (norms-r28-6): the pages, the schema's
//! documents and the listings `atomos init` writes.

use std::path::{Path, PathBuf};

use atomos_config::error::Error;
use atomos_config::project;

/// The help's words of what a language is, short of deprecation.
const HELD: &str = "each subtag one the IANA Language Subtag Registry holds";

/// What the words say of deprecation, as the predicate refuses it: of a
/// subtag, and of a whole tag of subtags each current.
const NOT_DEPRECATED: &str = ", and neither a subtag nor a tag it deprecates";

/// The pages and documents that describe the project's `language` by hand,
/// from the crate's directory.
const DESCRIBING: [&str; 9] = [
    "../../docs/unassertable-schema-fields.md",
    "../../docs/specification/document.md",
    "../../docs/schema/README.md",
    "../../docs/schema/reference/atomos.project.yaml",
    "../../docs/schema/glossary.yaml",
    "../../docs/schema/rules.md",
    "../../docs/schema/project.schema.json",
    "../../manual/src/concepts/projects-machines-and-settings.md",
    "../../manual/src/reference/release-document.md",
];

/// The `atomos.project.yaml` files under `directory` and its directories.
fn listed_project_files(directory: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let entries = std::fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("{}: {}", directory.display(), atomos_error::said(&error)));
    for entry in entries {
        let path = entry.expect("the directory lists its entry").path();
        if path.is_dir() {
            found.extend(listed_project_files(&path));
        } else if path
            .file_name()
            .is_some_and(|name| name == "atomos.project.yaml")
        {
            found.push(path);
        }
    }
    found
}

/// Verifies: REQ-DOCUMENT-6. Technique: exhaustive. Oracle: specification.
/// The refusal's words say that a deprecated subtag is refused, as `iw`,
/// which the registry holds, is, and a deprecated whole tag, as `sgn-BR`,
/// whose subtags are each current, is; every page and schema document that
/// describes the language says so in the same words, and so does each
/// listing `atomos init` wrote, with neither "a BCP 47 tag" nor the words
/// short of deprecation anywhere.
#[test]
fn the_language_is_described_in_its_help_s_words_wherever_it_is_described() {
    for (deprecated, instead) in [("iw", "he"), ("sgn-BR", "bzs")] {
        let invalid = match project::read(
            "atomos.project.yaml",
            &format!(
                "name: solo\nlanguage: {deprecated}\nmachines:\n  - name: solo\n    \
                 instances: one\n"
            ),
        ) {
            Err(Error::Invalid(invalid)) if invalid.field == "language" => invalid,
            Err(other) => panic!("refused otherwise: {}", atomos_error::said(&other)),
            Ok(_) => panic!("{deprecated} taken, which the registry deprecates"),
        };
        assert!(
            invalid.problem.contains(&format!("write `{instead}`")),
            "{deprecated}: {}",
            invalid.problem
        );
        assert!(
            invalid
                .expected
                .contains(&format!("{HELD}{NOT_DEPRECATED}")),
            "{deprecated}: {}",
            invalid.expected
        );
    }
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let pages = DESCRIBING.iter().map(|page| (here.join(page), true));
    // A listing a person wrote by hand need not describe the language;
    // those `atomos init` wrote do.
    let listings = listed_project_files(&here.join("../../manual/listings"));
    let listings = listings.into_iter().map(|listing| (listing, false));
    let mut listed = 0_usize;
    for (page, describes) in pages.chain(listings) {
        let text = std::fs::read_to_string(&page)
            .unwrap_or_else(|error| panic!("{}: {}", page.display(), atomos_error::said(&error)));
        // Read as one line of words, a YAML comment's `#` at the start of
        // each of its lines left out.
        let text = text
            .split_whitespace()
            .filter(|word| *word != "#")
            .collect::<Vec<_>>()
            .join(" ");
        let at = page.display();
        assert!(!text.contains("a BCP 47 tag"), "{at}");
        assert!(
            !describes || text.contains(HELD),
            "{at} does not describe the language"
        );
        listed += usize::from(!describes && text.contains(HELD));
        for (place, _) in text.match_indices(HELD) {
            let from = text.get(place..).unwrap_or_default();
            assert!(
                from.get(HELD.len()..)
                    .is_some_and(|after| after.starts_with(NOT_DEPRECATED)),
                "{at}: the words stop short of deprecation at {}",
                from.chars().take(120).collect::<String>()
            );
        }
    }
    assert!(listed > 0, "no listing `atomos init` wrote is read");
}
