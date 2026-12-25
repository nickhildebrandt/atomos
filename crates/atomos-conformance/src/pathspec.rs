// SPDX-License-Identifier: Apache-2.0

//! A rule's places as Git reads them: each a pathspec of the forms the
//! driver writes -- a path, which names itself and what is beneath it, or
//! `:(glob)` and a pattern of names, `*` and `?` within one and `**` any
//! number of them (gitglossary(7), "pathspec"). One reading, for the
//! driver that lists what a place names and for the rules' own tests that
//! hold their cases to their places.

/// One step of a pathspec's path: a name, or a glob's pattern for one, or
/// any number of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step<'a> {
    /// A name as written.
    Name(&'a str),
    /// A pattern of `*` and `?` for one name.
    Pattern(&'a str),
    /// `**`: none, one or more names.
    Any,
}

/// Whether `pattern` -- of `*`, any run of bytes, and `?`, any one, the rest
/// as written -- takes all of `name`.
fn matches(pattern: &[u8], name: &[u8]) -> bool {
    match pattern.split_first() {
        None => name.is_empty(),
        Some((b'*', rest)) => (0..=name.len()).any(|at| matches(rest, &name[at..])),
        Some((&byte, rest)) => name
            .split_first()
            .is_some_and(|(&first, after)| (byte == b'?' || byte == first) && matches(rest, after)),
    }
}

/// The steps of `place`, a pathspec of those the driver writes: a path,
/// which names itself and everything beneath it, or `:(glob)` and a
/// pattern; none where it is of any other form, which may name anything.
fn steps(place: &str) -> Option<Vec<Step<'_>>> {
    // A bracket expression or an escape is no form the driver writes.
    if place.contains(['[', '\\']) {
        return None;
    }
    if let Some(pattern) = place.strip_prefix(":(glob)") {
        return Some(
            pattern
                .split('/')
                .filter(|name| !name.is_empty())
                .map(|name| match name {
                    "**" => Step::Any,
                    name if name.contains(['*', '?']) => Step::Pattern(name),
                    name => Step::Name(name),
                })
                .collect(),
        );
    }
    // Any other magic; or a wildcard, which Git matches across `/` in a
    // pathspec without magic.
    if place.starts_with(':') || place.contains(['*', '?']) {
        return None;
    }
    Some(
        place
            .split('/')
            .filter(|name| !name.is_empty())
            .map(Step::Name)
            .chain([Step::Any])
            .collect(),
    )
}

/// Whether `place` may name a path beneath `link`, a path from the root:
/// whether its steps take every name of `link` and may take one more. A
/// place of a form the driver does not write may name anything.
#[must_use]
pub fn beneath(link: &str, place: &str) -> bool {
    fn after(steps: &[Step<'_>], names: &[&str]) -> bool {
        match (steps.split_first(), names.split_first()) {
            // Every name of the link taken, and a step left for one more.
            (Some(_), None) => true,
            (None, _) => false,
            (Some((Step::Any, rest)), Some((_, below))) => {
                after(rest, names) || after(steps, below)
            }
            (Some((Step::Name(written), rest)), Some((name, below))) => {
                written == name && after(rest, below)
            }
            (Some((Step::Pattern(pattern), rest)), Some((name, below))) => {
                matches(pattern.as_bytes(), name.as_bytes()) && after(rest, below)
            }
        }
    }
    steps(place).is_none_or(|steps| {
        let names: Vec<&str> = link.split('/').collect();
        after(&steps, &names)
    })
}

/// Whether `place`, a pathspec of those the driver writes, names `path`, a
/// file's path from the root, as Git's pathspecs name it: a path names
/// itself and what is beneath it, a glob what its steps take whole. The
/// empty place, and one of a form the driver does not write, name every path.
#[must_use]
pub fn named(path: &str, place: &str) -> bool {
    fn taken(steps: &[Step<'_>], names: &[&str]) -> bool {
        match (steps.split_first(), names.split_first()) {
            (None, None) => true,
            (Some((Step::Any, rest)), _) => {
                taken(rest, names)
                    || names
                        .split_first()
                        .is_some_and(|(_, below)| taken(steps, below))
            }
            (None, Some(_)) | (Some(_), None) => false,
            (Some((Step::Name(written), rest)), Some((name, below))) => {
                written == name && taken(rest, below)
            }
            (Some((Step::Pattern(pattern), rest)), Some((name, below))) => {
                matches(pattern.as_bytes(), name.as_bytes()) && taken(rest, below)
            }
        }
    }
    place.is_empty()
        || steps(place).is_none_or(|steps| {
            let names: Vec<&str> = path.split('/').collect();
            taken(&steps, &names)
        })
}

#[cfg(test)]
mod tests {
    /// Verifies: REQ-DEP-1. Technique: equivalence partitioning over the
    /// pathspecs the driver writes -- a literal path, which names itself and
    /// everything beneath it; a glob's `**`, any number of names, its `*`
    /// and `?` within one; a form it does not write -- and over where the
    /// link stands to what each names: above it, at it, beside it. Oracle:
    /// specification -- Git's pathspecs (gitglossary(7), "pathspec"), the
    /// link above a path the place could name.
    #[test]
    fn a_place_names_a_path_beneath_a_link_as_git_s_pathspecs_would() {
        for (link, place, expected) in [
            ("ci", "ci/deny-shipped.toml", true),
            ("ci", "deny.toml", false),
            ("crates", "crates/", true),
            ("crates/a", "crates/", true),
            ("crates/a/src", "crates/a/src/main.rs", true),
            ("docs", "crates/", false),
            (".cargo", ":(glob)**/.cargo/config.toml", true),
            ("a/b/.cargo", ":(glob)**/.cargo/config.toml", true),
            ("x", ":(glob)**/*.rs", true),
            ("crates", ":(glob)crates/*/Cargo.toml", true),
            ("crates/a", ":(glob)crates/*/Cargo.toml", true),
            ("crates/a/Cargo.toml", ":(glob)crates/*/Cargo.toml", false),
            ("crates/a/src", ":(glob)crates/*/Cargo.toml", false),
            ("docs/a", ":(glob)crates/*/Cargo.toml", false),
            ("crates/a-b", ":(glob)crates/a?b/x", true),
            ("crates/ab", ":(glob)crates/a?b/x", false),
            ("crates/abc", ":(glob)crates/a*c/x", true),
            ("crates/abd", ":(glob)crates/a*c/x", false),
            // Forms the driver does not write may name any path.
            ("docs", ":(glob)crates/[ab]/x", true),
            ("docs", ":(literal)crates", true),
            ("docs", "crates/*.rs", true),
        ] {
            assert_eq!(super::beneath(link, place), expected, "{link} {place}");
        }
    }

    /// Verifies: REQ-CI-24, REQ-CI-384. Technique: partition -- a path, a
    /// glob at any depth, the empty place, a form the driver does not write. Oracle:
    /// specification -- Git's pathspecs (gitglossary(7), "pathspec").
    #[test]
    fn a_place_names_a_file_as_git_s_pathspecs_would() {
        for (path, place, held) in [
            ("ci/a.tsv", "ci/", true),
            ("cix/a.tsv", "ci/", false),
            ("Cargo.toml", "Cargo.toml", true),
            ("crates/a/Cargo.toml", ":(glob)crates/**/Cargo.toml", true),
            (
                "crates/a/b/c/Cargo.toml",
                ":(glob)crates/**/Cargo.toml",
                true,
            ),
            (
                "crates/a/Cargo.toml.orig",
                ":(glob)crates/**/Cargo.toml",
                false,
            ),
            ("Cargo.toml", ":(glob)crates/**/Cargo.toml", false),
            ("a/b.rs", ":(glob)**/*.rs", true),
            ("b.rs", ":(glob)**/*.rs", true),
            ("x", "", true),
            ("x", ":(icase)y", true),
        ] {
            assert_eq!(super::named(path, place), held, "{path} by {place}");
        }
    }
}
