// SPDX-License-Identifier: Apache-2.0

//! The origin each Rust file of an adopted crate's `src/` states (CONTRIBUTING
//! §5d rule 47, "Each file of an adopted crate says what it follows"): the
//! first paragraph of its inner documentation, derived from the lines of
//! `## Files` that name the file -- ``Follows `<upstream>`: `<path>`,
//! `<path>`; `<upstream>`: `<path>`; <what atomos changed>.``, or
//! `atomos's own.` for a file listed `own`. The names and paths are code
//! spans, as a path's `_` is code to the documentation's reader
//! (`clippy::doc_markdown`); a file `include!`d into another, which can hold
//! no inner documentation, says it in the first paragraph of its leading
//! `//` comment instead.

/// What a file of atomos's own says.
pub(super) const OWN: &str = "atomos's own.";

/// The word the origin of a file that follows an upstream opens with.
const FOLLOWS: &str = "Follows ";

/// What a file is to say of its origin: the upstream files it follows, by
/// upstream in the order its lines name them, each upstream's paths in
/// that order; none for a file of atomos's own.
pub(super) type Origin = Vec<(String, Vec<String>)>;

/// The first paragraph of the comments led by `leader` -- `//!`, the inner
/// documentation, or `//` for a file `include!`d -- of the Rust file
/// `text`: its lines from the first to the first empty one, or to the first
/// line that is none, joined by single spaces, with the line it begins on;
/// `None` where the file has no such line. The SPDX line is no paragraph of
/// a `//` comment.
pub(super) fn paragraph(text: &str, leader: &str) -> Option<(String, usize)> {
    let mut lines = text.lines().enumerate();
    let (first, opening) = lines.find_map(|(index, line)| {
        led(line, leader)
            .filter(|said| !said.trim().starts_with("SPDX-License-Identifier:"))
            .filter(|said| !said.trim().is_empty())
            .map(|said| (index + 1, said))
    })?;
    let mut said = vec![opening.trim()];
    for (_, line) in lines {
        match led(line, leader).map(str::trim) {
            Some(more) if !more.is_empty() => said.push(more),
            _ => break,
        }
    }
    Some((said.join(" ").trim().to_owned(), first))
}

/// What follows `leader` on `line`, where it leads it: `//` leads no
/// `//!` or `///` line, which are documentation.
fn led<'a>(line: &'a str, leader: &str) -> Option<&'a str> {
    let said = line.trim_start().strip_prefix(leader)?;
    (!(leader == "//" && said.starts_with(['!', '/']))).then_some(said)
}

/// The text of `said` as a code span, `` `<text>` ``: none where it is no
/// span or holds a space.
fn spanned(said: &str) -> Option<&str> {
    said.strip_prefix('`')
        .and_then(|inner| inner.strip_suffix('`'))
        .filter(|inner| !inner.is_empty() && !inner.contains(['`', ' ']))
}

/// What a file's first paragraph states of its origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Stated {
    /// It is atomos's own.
    Own,
    /// It follows these upstream files.
    Follows(Origin),
}

impl Stated {
    /// What a file whose origin is `origin` -- `None` for atomos's own --
    /// is to state.
    pub(super) fn of(origin: Option<&Origin>) -> Self {
        origin.map_or(Self::Own, |origin| Self::Follows(origin.clone()))
    }
}

/// The origin the paragraph `said` states, its upstreams those of
/// `declared`: [`Stated::Own`] for a file of atomos's own,
/// [`Stated::Follows`] for one that follows upstream files and says what
/// atomos changed, `None`
/// where it states neither in the form -- a file that follows upstream
/// files without a clause of what atomos changed in them among it, for the
/// clause is the notice the upstream's licence asks of a changed file
/// (Apache-2.0 section 4(b), the GPL's section 5(a)).
pub(super) fn stated(said: &str, declared: &[&str]) -> Option<Stated> {
    if said == OWN {
        return Some(Stated::Own);
    }
    let body = said.strip_prefix(FOLLOWS)?.strip_suffix('.')?;
    let mut origin: Origin = Vec::new();
    let mut changed = false;
    for part in body.split("; ") {
        let group = part.split_once(": ").and_then(|(name, paths)| {
            let name = spanned(name).filter(|name| declared.contains(name))?;
            let paths: Option<Vec<String>> = paths
                .split(", ")
                .map(|path| spanned(path).map(str::to_owned))
                .collect();
            Some((name.to_owned(), paths?))
        });
        if let Some(group) = group {
            origin.push(group);
        } else {
            // The rest is the author's clause of what atomos changed.
            changed = !part.trim().is_empty();
            break;
        }
    }
    (!origin.is_empty() && changed).then_some(Stated::Follows(origin))
}

/// The paragraph a file whose origin is `origin` -- `None` for atomos's
/// own -- opens with, its clause of what atomos changed left to its
/// author.
pub(super) fn derived(origin: Option<&Origin>) -> String {
    origin.map_or_else(
        || OWN.to_owned(),
        |origin| {
            let groups: Vec<String> = origin
                .iter()
                .map(|(upstream, paths)| {
                    let paths: Vec<String> = paths.iter().map(|path| format!("`{path}`")).collect();
                    format!("`{upstream}`: {}", paths.join(", "))
                })
                .collect();
            format!("{FOLLOWS}{}; <what atomos changed>.", groups.join("; "))
        },
    )
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{OWN, Stated, derived, paragraph, stated};

    /// Verifies: REQ-CI-635 (each file says what it follows, CONTRIBUTING
    /// §5d rule 47). Technique: partition, the paragraph's place and its
    /// end, of the documentation and of a leading comment. Oracle:
    /// specification.
    #[test]
    fn the_first_paragraph_of_the_documentation_is_read_across_its_lines() {
        assert_eq!(
            paragraph(
                "// SPDX-License-Identifier: Apache-2.0\n\n//! Follows `calloop`: `src/a.rs`,\n//!   `src/b.rs`; atomos's own\n//! clause.\n//!\n//! The module.\n",
                "//!"
            ),
            Some((
                "Follows `calloop`: `src/a.rs`, `src/b.rs`; atomos's own clause.".to_owned(),
                3
            ))
        );
        assert_eq!(
            paragraph("//! atomos's own.\nuse std::fmt;\n", "//!"),
            Some((OWN.to_owned(), 1))
        );
        assert_eq!(paragraph("// A comment.\nfn f() {}\n", "//!"), None);
        assert_eq!(
            paragraph(
                "// SPDX-License-Identifier: Apache-2.0\n//\n// Follows `up`: `src/t.rs`.\n//\n// The table.\n/// An item.\nconst T: u8 = 0;\n",
                "//"
            ),
            Some(("Follows `up`: `src/t.rs`.".to_owned(), 3))
        );
        assert_eq!(paragraph("//! Inner.\n/// Outer.\nfn f() {}\n", "//"), None);
    }

    /// Verifies: REQ-CI-635. Technique: partition, each form an origin is
    /// stated in and each way out of it. Oracle: specification.
    #[test]
    fn an_origin_is_stated_by_its_upstreams_and_paths_then_the_author_s_clause() {
        let declared = ["calloop", "quirc", "rqrr"];
        assert_eq!(stated(OWN, &declared), Some(Stated::Own));
        assert_eq!(
            stated("Follows `calloop`: `src/a.rs`; its timer alone.", &declared),
            Some(Stated::Follows(vec![(
                "calloop".to_owned(),
                vec!["src/a.rs".to_owned()]
            )]))
        );
        assert_eq!(
            stated(
                "Follows `rqrr`: `src/decode.rs`, `src/ecc.rs`; `quirc`: `lib/decode.c`; the \
                 mirror: atomos's own; and more.",
                &declared
            ),
            Some(Stated::Follows(vec![
                (
                    "rqrr".to_owned(),
                    vec!["src/decode.rs".to_owned(), "src/ecc.rs".to_owned()]
                ),
                ("quirc".to_owned(), vec!["lib/decode.c".to_owned()]),
            ]))
        );
        for refused in [
            "From calloop 0.14.5's `sys`.",
            "Follows `calloop`: `src/a.rs`.",
            "Follows `calloop`: `src/a.rs`; .",
            "Follows `calloop`: `src/a.rs`; `quirc`: `lib/decode.c`.",
            "Follows `calloop`: `src/a.rs`",
            "Follows calloop: src/a.rs.",
            "Follows `calloop`: src/a.rs.",
            "Follows `nobody`: `src/a.rs`.",
            "Follows the clause alone.",
            "Follows `calloop`: `src/a b.rs`.",
            "Follows `calloop`: ``.",
            "atomos's own",
            "atomos's own: the bpf calls.",
        ] {
            assert_eq!(stated(refused, &declared), None, "{refused}");
        }
    }

    /// Verifies: REQ-CI-635. Technique: partition, an own file and one of
    /// two upstreams. Oracle: specification (the derived paragraph is the
    /// one the finding asks for).
    #[test]
    fn the_paragraph_asked_for_is_derived_from_the_lines() {
        assert_eq!(derived(None), OWN);
        assert_eq!(
            derived(Some(&vec![
                ("a".to_owned(), vec!["x.rs".to_owned(), "y.rs".to_owned()]),
                ("b".to_owned(), vec!["z.c".to_owned()]),
            ])),
            "Follows `a`: `x.rs`, `y.rs`; `b`: `z.c`; <what atomos changed>."
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-635. Technique: property, a round trip. Oracle:
        /// invariant (an origin written in the form is read back as
        /// written, and is out of it without its clause of what atomos
        /// changed).
        #[test]
        fn an_origin_written_in_the_form_is_read_back(
            paths in proptest::collection::vec("[a-z][a-z0-9_/]{0,12}\\.rs", 1..4),
            clause in "[a-z][a-z ,]{0,30}",
        ) {
            let spans: Vec<String> = paths.iter().map(|path| format!("`{path}`")).collect();
            let said = format!("Follows `up`: {}; {clause}.", spans.join(", "));
            prop_assert_eq!(
                stated(&said, &["up"]),
                Some(Stated::Follows(vec![("up".to_owned(), paths)]))
            );
            let bare = format!("Follows `up`: {}.", spans.join(", "));
            prop_assert_eq!(stated(&bare, &["up"]), None);
        }
    }
}
