// SPDX-License-Identifier: Apache-2.0

//! The strings the claims' derivation writes shaped as a claim's id, as
//! `data/claim-ids` keeps them for the crates that ask: the module contract
//! of atomos-modules holds each to the module that makes it, and asks them
//! through `atomos_config::expectations::written_ids` rather than read this
//! crate's source (CONTRIBUTING.md 5d rule 7). Here the source is read --
//! this crate's own -- and the list held to it both ways; `ATOMOS_BLESS=1`
//! (`cargo xtask bless atomos-config claim_ids`) writes it again.
//!
//! The source is read as Rust with syn (decision 0007), not as text: an id
//! handed to a helper, chosen in a `match` or written in a macro is a
//! string all the same, and a test module's ids and the documentation's
//! are not the derivation's.

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use common::scratch;

/// The list, from this crate's directory.
const LIST: &str = "data/claim-ids";

/// The list's comments, before its ids.
const HEAD: &str = "\
# The strings the claims' derivation, src/expectations, writes shaped as a
# claim's id -- an area, a colon, and a facet or the part it fills in first,
# as `networks:answers/{on}/{name}` -- each once, in order: @generated from
# the source by tests/claim_ids.rs, which holds the list to it both ways
# (`cargo xtask bless atomos-config claim_ids` writes it again). Another
# crate asks them through `atomos_config::expectations::written_ids` and
# never reads the source (CONTRIBUTING.md 5d rule 7).
";

/// Whether `attributes` hold `cfg(test)`: what they stand on is a test's.
fn tests(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        attribute.path().is_ident("cfg")
            && attribute
                .parse_args::<syn::Ident>()
                .is_ok_and(|what| what == "test")
    })
}

/// Every string literal of the Rust files below `directory`, at any depth,
/// but a `#[cfg(test)]` module's -- inline, or a file of its own that says
/// `#![cfg(test)]` -- and an attribute's -- documentation is one -- and
/// every one among a macro's arguments.
///
/// # Errors
///
/// A directory that is not there or holds no Rust file -- nothing read is
/// no pass -- and a file that is not Rust.
fn derivation_strings(directory: &Path) -> Result<Vec<String>, String> {
    use syn::visit::Visit;

    struct Strings(Vec<String>);
    impl<'ast> Visit<'ast> for Strings {
        // Documentation and `cfg`: neither writes a claim.
        fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}
        fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
            if !tests(&module.attrs) {
                syn::visit::visit_item_mod(self, module);
            }
        }
        fn visit_lit_str(&mut self, literal: &'ast syn::LitStr) {
            self.0.push(literal.value());
        }
        // A macro's arguments are tokens to syn, not expressions.
        fn visit_macro(&mut self, called: &'ast syn::Macro) {
            let tokens = syn::buffer::TokenBuffer::new2(called.tokens.clone());
            strings_in(tokens.begin(), &mut self.0);
        }
    }

    let mut files: Vec<PathBuf> = Vec::new();
    let mut directories = vec![directory.to_path_buf()];
    while let Some(at) = directories.pop() {
        let entries = std::fs::read_dir(&at).map_err(|error| {
            format!(
                "{} is not there: {}",
                at.display(),
                atomos_error::said(&error)
            )
        })?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                directories.push(path);
            } else if path.extension().is_some_and(|kind| kind == "rs") {
                files.push(path);
            }
        }
    }
    if files.is_empty() {
        return Err(format!("{} holds no Rust file", directory.display()));
    }
    let mut strings = Strings(Vec::new());
    for file in files {
        let source = std::fs::read_to_string(&file)
            .map_err(|error| format!("{}: {}", file.display(), atomos_error::said(&error)))?;
        let parsed = syn::parse_file(&source).map_err(|error| {
            format!(
                "{}: not Rust: {}",
                file.display(),
                atomos_error::said(&error)
            )
        })?;
        // A module's tests moved to a file of their own say so at its top.
        if !tests(&parsed.attrs) {
            strings.visit_file(&parsed);
        }
    }
    Ok(strings.0)
}

/// The string literals among tokens, in groups too.
fn strings_in(mut cursor: syn::buffer::Cursor<'_>, found: &mut Vec<String>) {
    while !cursor.eof() {
        if let Some((inner, _, _, after)) = cursor.any_group() {
            strings_in(inner, found);
            cursor = after;
        } else if let Some((literal, after)) = cursor.literal() {
            if let syn::Lit::Str(text) = syn::Lit::new(literal) {
                found.push(text.value());
            }
            cursor = after;
        } else if let Some((_, after)) = cursor.token_tree() {
            cursor = after;
        } else {
            break;
        }
    }
}

/// Whether `written` is shaped as a claim's id: an area -- a lower-case
/// letter, then lower-case letters, digits and `_` -- a colon, and a facet
/// that begins with one of those or with a part filled in, `{`.
fn id_shaped(written: &str) -> bool {
    let Some((area, facet)) = written.split_once(':') else {
        return false;
    };
    let mut letters = area.chars();
    letters
        .next()
        .is_some_and(|first| first.is_ascii_lowercase())
        && letters
            .all(|letter| letter.is_ascii_lowercase() || letter.is_ascii_digit() || letter == '_')
        && facet.chars().next().is_some_and(|first| {
            first.is_ascii_lowercase() || first.is_ascii_digit() || first == '_' || first == '{'
        })
}

/// The strings of the derivation below `directory` shaped as an id, each
/// once, in order.
fn derived_ids(directory: &Path) -> Result<BTreeSet<String>, String> {
    Ok(derivation_strings(directory)?
        .into_iter()
        .filter(|written| id_shaped(written))
        .collect())
}

/// The list's text: its comments, then each of `ids` on a line.
fn list(ids: &BTreeSet<String>) -> String {
    let mut text = HEAD.to_owned();
    for id in ids {
        text.push_str(id);
        text.push('\n');
    }
    text
}

/// Verifies: REQ-CI-50. Technique: exhaustive. Oracle: approved.
///
/// The golden is `data/claim-ids`, held both ways to every string of the
/// derivation's source, read as Rust. The list is every string the
/// derivation writes shaped as an id, each once, in order, and nothing
/// else; a string of the shape that breaks a line would break the list's
/// form and is refused.
#[test]
fn the_list_is_every_id_the_derivation_writes() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let written = derived_ids(&here.join("src/expectations")).unwrap_or_else(|why| panic!("{why}"));
    let broken: Vec<&String> = written.iter().filter(|id| id.contains('\n')).collect();
    assert!(broken.is_empty(), "ids that break a line: {broken:?}");
    let path = here.join(LIST);
    if std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1") {
        std::fs::write(&path, list(&written)).expect("the list written");
        return;
    }
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let kept: BTreeSet<String> = atomos_config::expectations::written_ids()
        .map(str::to_owned)
        .collect();
    let new: Vec<&String> = written.difference(&kept).collect();
    let gone: Vec<&String> = kept.difference(&written).collect();
    assert!(
        new.is_empty() && gone.is_empty() && text == list(&written),
        "{} is not the ids the derivation writes -- `cargo xtask bless atomos-config claim_ids` \
         writes it again, and the module contract then asks whose each new one is:\n\
         written, not kept: {new:?}\nkept, written no more: {gone:?}",
        path.display()
    );
}

/// Verifies: REQ-CI-50. Technique: partition. Oracle: specification.
///
/// The specification is the Rust Reference's literals, attributes and
/// modules. A string is read from each place code writes one -- a
/// function, a constant, a macro's arguments, a raw string, a file below
/// another -- and from none of a test module, documentation, an attribute,
/// a byte string or a comment; a directory not there, one with no Rust and
/// a file that is no Rust are no pass.
#[test]
fn the_derivation_s_strings_are_its_code_s_and_never_its_tests_or_documentation() {
    let directory = scratch();
    let derivation = directory.path().join("expectations");
    assert!(
        derivation_strings(&derivation)
            .expect_err("no directory")
            .contains("is not there")
    );
    std::fs::create_dir_all(derivation.join("deeper")).expect("a directory");
    assert!(
        derivation_strings(&derivation)
            .expect_err("no file")
            .contains("holds no Rust file")
    );
    std::fs::write(
        derivation.join("dns.rs"),
        "//! \"dns:module_documented\"\n\
         /// \"dns:documented\"\n\
         #[expect(dead_code, reason = \"dns:attribute\")]\n\
         fn claims() {\n\
             // \"dns:commented\"\n\
             let _ = (\"dns:servers\", b\"dns:bytes\", r#\"dns:raw\"#);\n\
             let _ = format!(\"dns:reaches/{}\", vec![\"dns:in_a_macro\"].len());\n\
         }\n\
         const C: &str = \"dns:constant\";\n\
         #[cfg(test)]\n\
         mod tests {\n\
             const T: &str = \"dns:tested\";\n\
         }\n",
    )
    .expect("written");
    std::fs::write(
        derivation.join("deeper/kiosk.rs"),
        "const K: &str = \"kiosk:command\";\n",
    )
    .expect("written");
    let read = derived_ids(&derivation).expect("read");
    assert_eq!(
        read,
        [
            "dns:constant",
            "dns:in_a_macro",
            "dns:raw",
            "dns:reaches/{}",
            "dns:servers",
            "kiosk:command",
        ]
        .map(str::to_owned)
        .into_iter()
        .collect::<BTreeSet<String>>()
    );
    std::fs::write(derivation.join("broken.rs"), "fn {").expect("written");
    assert!(
        derivation_strings(&derivation)
            .expect_err("no Rust")
            .contains("not Rust")
    );
}

/// Verifies: REQ-CI-50. Technique: boundary. Oracle: specification.
///
/// The specification is the id's shape, `<area>:<facet>`
/// (`Expectation::id`). A string is shaped as an id at each edge of the
/// shape, and not one step past it.
#[test]
fn a_string_is_shaped_as_an_id_by_its_area_its_colon_and_its_facet() {
    for shaped in ["a:b", "a:{x}", "a1_:b", "a:1", "a:_", "a:b:c", "a:b c"] {
        assert!(id_shaped(shaped), "{shaped}");
    }
    for unshaped in [
        "", "ab", ":b", "a:", "A:b", "1a:b", "_a:b", "a-b:c", "a b:c", "a:B", "a: b", "a:-b",
    ] {
        assert!(!id_shaped(unshaped), "{unshaped}");
    }
}
