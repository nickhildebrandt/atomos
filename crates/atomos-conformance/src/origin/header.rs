// SPDX-License-Identifier: Apache-2.0

//! The origin each Rust file of a ported or studied crate's `src/` states
//! (CONTRIBUTING §5d rule 47, "Each file says what it follows"; desktop
//! rule R19.1): the first paragraph of its inner documentation (`//!`),
//! ``Follows `<upstream>`: `<path>`, `<path>`; `<upstream>`: `<path>`; <what
//! atomos changed>.`` -- of a ported crate derived from the lines of its
//! `## Files` that name the file, the upstreams and their paths in the
//! lines' order -- or `atomos's own.` for a file of atomos's own. The names
//! and paths are code spans, as a path's `_` is code to the documentation's
//! reader (`clippy::doc_markdown`); the last clause, what atomos changed,
//! is the author's and never left out, for it is the notice the upstream's
//! licence asks a changed file to carry (the GPL's section 5(a), Apache-2.0
//! section 4(b)). No version stands in it: the manifest's `follows` is the
//! one place the version stands.

/// What a file of atomos's own says.
pub(super) const OWN: &str = "atomos's own.";

/// The word the origin of a file that follows an upstream opens with.
const FOLLOWS: &str = "Follows ";

/// The upstream files a file follows: by upstream, in the order its lines
/// name them, each upstream's paths in that order.
pub(super) type Origin = Vec<(String, Vec<String>)>;

/// What a file's first paragraph states of its origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Stated {
    /// It is atomos's own.
    Own,
    /// It follows these upstream files, and says what atomos changed.
    Follows(Origin),
}

/// The first paragraph of the inner documentation of the Rust file `text`:
/// its `//!` lines from the first to the first empty one, or to the first
/// line that is none, joined by single spaces, with the line it begins on;
/// `None` where the file has no `//!` line with words.
pub(super) fn paragraph(text: &str) -> Option<(String, usize)> {
    let mut lines = text.lines().enumerate();
    let (first, opening) = lines.find_map(|(index, line)| {
        led(line)
            .filter(|said| !said.trim().is_empty())
            .map(|said| (index + 1, said))
    })?;
    let mut said = vec![opening.trim()];
    for (_, line) in lines {
        match led(line).map(str::trim) {
            Some(more) if !more.is_empty() => said.push(more),
            _ => break,
        }
    }
    Some((said.join(" "), first))
}

/// What follows `//!` on `line`, where it leads it.
fn led(line: &str) -> Option<&str> {
    line.trim_start().strip_prefix("//!")
}

/// The text of `said` as a code span, `` `<text>` ``: none where it is no
/// span or holds a space.
fn spanned(said: &str) -> Option<&str> {
    said.strip_prefix('`')
        .and_then(|inner| inner.strip_suffix('`'))
        .filter(|inner| !inner.is_empty() && !inner.contains(['`', ' ']))
}

/// The origin the paragraph `said` states, its upstreams among `declared`:
/// [`Stated::Own`] for a file of atomos's own, [`Stated::Follows`] for one
/// that names upstream files and then says what atomos changed; `None`
/// where it states neither in the form -- a file that names upstream files
/// without the clause of what atomos changed among it, or names an upstream
/// not declared in the group's form.
pub(super) fn stated(said: &str, declared: &[&str]) -> Option<Stated> {
    if said == OWN {
        return Some(Stated::Own);
    }
    let body = said.strip_prefix(FOLLOWS)?.strip_suffix('.')?;
    let mut origin: Origin = Vec::new();
    let mut changed = false;
    for part in body.split("; ") {
        let group = part.split_once(": ").and_then(|(name, paths)| {
            let name = spanned(name)?;
            let paths: Option<Vec<String>> = paths
                .split(", ")
                .map(|path| spanned(path).map(str::to_owned))
                .collect();
            Some((name.to_owned(), paths?))
        });
        if let Some(group) = group {
            if !declared.contains(&group.0.as_str()) {
                return None;
            }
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
/// own -- opens with, its clause of what atomos changed left to its author.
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

/// The origin of each file the pairs `listed` name -- `(upstream, path)`,
/// or `None` for atomos's own, and the file, in the list's order -- by
/// file: its upstreams in the order the list first names them, each one's
/// paths in their order; a file listed only as atomos's own has none.
pub(super) fn origins<'a>(
    listed: impl IntoIterator<Item = (Option<(&'a str, &'a str)>, &'a str)>,
) -> std::collections::BTreeMap<String, Option<Origin>> {
    let mut origins: std::collections::BTreeMap<String, Option<Origin>> =
        std::collections::BTreeMap::new();
    for (upstream, file) in listed {
        let origin = origins.entry(file.to_owned()).or_default();
        let Some((name, path)) = upstream else {
            continue;
        };
        let groups = origin.get_or_insert_with(Vec::new);
        if let Some((_, paths)) = groups.iter_mut().find(|(group, _)| group == name) {
            paths.push(path.to_owned());
        } else {
            groups.push((name.to_owned(), vec![path.to_owned()]));
        }
    }
    origins
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{OWN, Stated, derived, origins, paragraph, stated};

    /// Verifies: REQ-CI-6163 (each file of a ported or studied crate says
    /// its origin first). Technique: partition -- the paragraph after the
    /// licence line, across its lines; one ended by an empty `//!` line and
    /// by code; a file with no documentation. Oracle: specification
    /// (CONTRIBUTING §5d rule 47, the first paragraph of `//!`).
    #[test]
    fn the_first_paragraph_of_the_documentation_is_read_across_its_lines() {
        assert_eq!(
            paragraph(
                "// SPDX-License-Identifier: GPL-3.0-or-later\n\n//! Follows `gnome-clocks`: `src/a.vala`,\n//!   `src/b.vala`; ported\n//! to Rust.\n//!\n//! The module.\n"
            ),
            Some((
                "Follows `gnome-clocks`: `src/a.vala`, `src/b.vala`; ported to Rust.".to_owned(),
                3
            ))
        );
        assert_eq!(
            paragraph("//! atomos's own.\nfn a() {}\n//! no more\n"),
            Some((OWN.to_owned(), 1))
        );
        assert_eq!(
            paragraph("// SPDX-License-Identifier: GPL-3.0-or-later\nfn a() {}\n"),
            None
        );
        assert_eq!(paragraph("//!\n//!   \n"), None);
    }

    /// Verifies: REQ-CI-6163. Technique: partition -- atomos's own; one
    /// upstream with two paths and a clause; two upstreams; a group after
    /// the clause read as the clause; no clause; an undeclared upstream,
    /// first or after a declared one; a path that is no code span; no `Follows`; no full stop. Oracle:
    /// specification (rule 47's one form).
    #[test]
    fn an_origin_is_stated_in_one_form_with_what_atomos_changed() {
        let declared = ["gnome-shell", "mutter"];
        assert_eq!(stated(OWN, &declared), Some(Stated::Own));
        assert_eq!(
            stated(
                "Follows `gnome-shell`: `js/ui/a.js`, `js/ui/b.js`; ported to Rust.",
                &declared
            ),
            Some(Stated::Follows(vec![(
                "gnome-shell".to_owned(),
                vec!["js/ui/a.js".to_owned(), "js/ui/b.js".to_owned()]
            )]))
        );
        assert_eq!(
            stated(
                "Follows `gnome-shell`: `js/ui/a.js`; `mutter`: `src/c.c`; ported; `mutter`: \
                 `src/d.c`.",
                &declared
            ),
            Some(Stated::Follows(vec![
                ("gnome-shell".to_owned(), vec!["js/ui/a.js".to_owned()]),
                ("mutter".to_owned(), vec!["src/c.c".to_owned()])
            ]))
        );
        for refused in [
            "Follows `gnome-shell`: `js/ui/a.js`.",
            "Follows `gnome-shell`: `js/ui/a.js`;  .",
            "Follows `glib`: `gio/a.c`; ported.",
            "Follows `gnome-shell`: `js/ui/a.js`; `glib`: `gio/a.c`; ported.",
            "Follows `gnome-shell`: js/ui/a.js; ported.",
            "Ported from `gnome-shell`: `js/ui/a.js`; ported.",
            "Follows `gnome-shell`: `js/ui/a.js`; ported",
            "atomos's own",
        ] {
            assert_eq!(stated(refused, &declared), None, "{refused}");
        }
    }

    /// Verifies: REQ-CI-6163. Technique: partition -- the list's pairs of
    /// one file over two upstreams in the list's order, a file of atomos's
    /// own, a file listed own and following (its upstream files count).
    /// Oracle: specification (the origin is derived from the lines naming
    /// the file, in their order).
    #[test]
    fn a_file_s_origin_is_derived_from_the_lines_that_name_it() {
        let derived_origins = origins([
            (Some(("mutter", "src/b.c")), "src/a.rs"),
            (Some(("gnome-shell", "js/a.js")), "src/a.rs"),
            (Some(("mutter", "src/c.c")), "src/a.rs"),
            (None, "src/lib.rs"),
        ]);
        assert_eq!(
            derived_origins["src/a.rs"],
            Some(vec![
                (
                    "mutter".to_owned(),
                    vec!["src/b.c".to_owned(), "src/c.c".to_owned()]
                ),
                ("gnome-shell".to_owned(), vec!["js/a.js".to_owned()])
            ])
        );
        assert_eq!(derived_origins["src/lib.rs"], None);
        assert_eq!(
            derived(derived_origins["src/a.rs"].as_ref()),
            "Follows `mutter`: `src/b.c`, `src/c.c`; `gnome-shell`: `js/a.js`; <what atomos \
             changed>."
        );
        assert_eq!(derived(None), OWN);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-6163. Technique: property. Oracle: invariant
        /// (the paragraph derived for an origin, its clause written, states
        /// that origin: the derivation and the reader are one form).
        #[test]
        fn a_derived_origin_with_its_clause_states_that_origin(
            groups in proptest::collection::vec(
                (0..2_usize, proptest::collection::vec("[a-z_/]{1,8}\\.c", 1..3)),
                1..3,
            ),
            clause in "[a-z][a-z ,]{0,20}",
        ) {
            let names = ["gnome-shell", "mutter"];
            let mut origin: super::Origin = Vec::new();
            for (name, paths) in groups {
                if let Some((_, known)) = origin.iter_mut().find(|(group, _)| group == names[name]) {
                    known.extend(paths);
                } else {
                    origin.push((names[name].to_owned(), paths));
                }
            }
            let said = derived(Some(&origin)).replace("<what atomos changed>", &clause);
            prop_assert_eq!(stated(&said, &names), Some(Stated::Follows(origin)));
        }
    }
}
