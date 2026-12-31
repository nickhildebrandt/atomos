// SPDX-License-Identifier: Apache-2.0

//! What a search looks for: the text a person typed, read by
//! atomos-patterns' one reading of a query ([`query`]) and compiled once
//! into its fast runner's two lazy DFAs ([`Held`]), which the search walks
//! the chunks with, one forwards, one backwards.

use atomos_patterns::held::{Held, Room};
use atomos_patterns::query::{self, Case, Error, Syntax};

use crate::literal::Literal;

/// A query compiled: its runner, and what its search may use beside.
#[derive(Debug, Clone)]
pub(crate) struct Compiled {
    /// The forward DFA, leftmost-first, and the reverse DFA, every match,
    /// which finds a match's start from its end and the starts of the
    /// matches before an offset.
    pub(crate) held: Held,
    /// A literal's characters, which its search waits for the rarest of.
    pub(crate) literal: Option<Literal>,
    /// Whether it looks at the bytes around a place.
    pub(crate) looks: bool,
}

/// `text` compiled as `syntax` reads it, with `case`, its states in
/// `room`.
///
/// # Errors
///
/// Why it cannot be searched for ([`Error`]).
pub(crate) fn compiled(
    text: &str,
    syntax: Syntax,
    case: Case,
    room: Room,
) -> Result<Compiled, Error> {
    let query = query::read(text, syntax, case)?;
    Ok(Compiled {
        held: Held::new(&query, room)?,
        literal: query.forms().map(Literal::of),
        looks: query.looks(),
    })
}

#[cfg(test)]
mod tests {
    use atomos_patterns::held::Room;
    use atomos_patterns::query::{Case, Error, Syntax};

    use super::compiled;

    /// The crates the manifest's `[dependencies]` and
    /// `[build-dependencies]` name: what a build of the crate links.
    fn linked(manifest: &str) -> Vec<&str> {
        let mut section = "";
        let mut linked = Vec::new();
        for line in manifest.lines().map(str::trim) {
            if let Some(name) = line
                .strip_prefix('[')
                .and_then(|line| line.strip_suffix(']'))
            {
                section = name;
            } else if matches!(section, "dependencies" | "build-dependencies")
                && let Some((name, _)) = line.split_once('=')
                && !line.starts_with('#')
            {
                linked.push(name.trim());
            }
        }
        linked
    }

    /// Verifies: R23.19. Technique: partition. Oracle: specification.
    #[test]
    fn find_links_atomos_patterns_and_never_the_regex_stack_itself() {
        // The coordinator's ruling of 2026-12-31: one reading of a pattern,
        // one set of dialects and errors, atomos-patterns'; its fast runner
        // is a module there, and find links it and not regex-automata.
        let links = linked(include_str!("../Cargo.toml"));
        assert!(links.contains(&"atomos-patterns"), "{links:?}");
        for refused in ["regex", "regex-automata", "regex-syntax"] {
            assert!(!links.contains(&refused), "find links {refused}: {links:?}");
        }
        // The reading of the manifest itself: a development dependency is
        // no link, a dependency is.
        let manifest = "[dependencies]\n# a = 1\nb = 1\n[dev-dependencies]\nc = 1\n\
                        [build-dependencies]\nd = { workspace = true }\n";
        assert_eq!(linked(manifest), ["b", "d"]);
    }

    /// Verifies: R23.19. Technique: boundary. Oracle: specification.
    #[test]
    fn a_query_too_large_to_hold_is_refused_and_one_refused_as_read_too() {
        let refused = |text: &str| {
            compiled(text, Syntax::Expression, Case::Sensitive, Room::default())
                .expect_err("a refusal")
        };
        assert_eq!(refused(r"(?:\w{100}){100}"), Error::TooLarge);
        // The reading's own refusals come through as atomos-patterns says
        // them.
        assert_eq!(refused(""), Error::Empty);
        assert_eq!(refused(r"\bword\b"), Error::WordBoundary);
        assert!(matches!(refused("ab(c"), Error::Malformed { at, .. } if at == (2..3)));
        assert_eq!(
            atomos_error::said(&Error::TooLarge),
            "the expression compiles to more than a search may hold: 10485760 bytes of its \
             automaton, 2097152 of its states each way"
        );
    }
}
