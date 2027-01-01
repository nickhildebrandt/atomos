// SPDX-License-Identifier: Apache-2.0

//! The trace: the one reader of what an item says it verifies (decision
//! 0279, section 1; decision 0259, section 2; CONTRIBUTING §7a).
//!
//! A test names the requirements and rules it verifies in its
//! documentation, in one form: a line `Verifies: <id>, <id>`, its ids
//! separated by commas up to the end of the line's first sentence --
//! `Verifies: REQ-CI-8. Technique: ...` verifies `REQ-CI-8` -- and the line
//! a paragraph of its own, anywhere in the doc comment, which is how
//! rustdoc keeps it apart from the text before it (decision 0279, section
//! 1, as amended 2026-12-25; REQ-CI-461). A line joined to the summary or
//! to another paragraph, which rustdoc reads into that paragraph, is
//! refused: its ids are read, and its line is said in [`Trace::joined`]
//! for the rule that refuses it. A check names the rules it holds in the
//! same form. The rules of this crate that read a trace (the
//! preconditions' C-UNSAFE-2, the quarantine's tests of security) read it
//! here, and so does the traceability check of roadmap M0.131: there is
//! one reader, so that no two can disagree on what a line says.
//!
//! Its rule, C-TRACE-2, refuses the other forms a line of comment opens
//! with: another key for what a test holds (`Requirement:`, `Holds:`), in
//! documentation or in a plain comment; a `Verifies:` line in a plain
//! comment, which no reader of documentation sees; and a `Verifies:` line
//! joined to the paragraph before it, a test's of a `proptest!` block's
//! among them. A line inside a string literal is the string's data, and no
//! comment. A key in the middle of a line, in a block comment or in a
//! `#[doc = "..."]` written out is prose the rule does not read. A file
//! that does not lex or does not parse is said as no Rust the rule can
//! read, as every rule of the crate says it.
//!
//! The techniques a test's inputs were chosen by are read for each
//! `Verifies:` line, from its paragraph after its ids, up to the next such
//! line: `Technique:` and a list separated by `, ` up to its sentence's end
//! (CONTRIBUTING §7a rule 4), the techniques of that line's ids alone. Each item names the
//! technique its first term is -- `partition (a, b)` and `boundary value
//! analysis` name `partition` and `boundary` -- written as rule 6's table
//! writes it, so that `equivalence partitioning` names none: the
//! traceability check (C-TRACE-3) holds a requirement's techniques to the
//! table's names, and prose names nothing it can count. The oracles are
//! read alike, from the list after `Oracle:` up to its sentence's end or a
//! `Technique:` key: a test names the one that decides it by rule 7's word
//! (`specification`, `relation`), which C-TRACE-1 holds it to.

use std::collections::BTreeSet;

use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// What one `Verifies:` line says: its ids, and the techniques of the
/// `Technique:` list and the oracles of the `Oracle:` list that follow them
/// in its paragraph, before the next `Verifies:` line -- the first term of
/// each item, in lower case, in the order written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    /// The ids the line names.
    pub ids: Vec<String>,
    /// The techniques it names for them.
    pub techniques: Vec<String>,
    /// The oracles it names for them, in the order written: C-TRACE-1 asks
    /// for one, by a word of rule 7's table.
    pub oracles: Vec<String>,
}

/// What an item's documentation says it verifies, each `Verifies:` line
/// joined to the paragraph before it said by `J`: syn's attribute that
/// holds it where [`read`] reads syn's, the attribute's place among the
/// documentation's where [`read_texts`] reads their texts.
pub struct Trace<J> {
    /// The ids its `Verifies:` lines name, in the order written.
    pub ids: Vec<String>,
    /// Each `Verifies:` line's ids, with the techniques its `Technique:`
    /// list names, in the order written.
    pub verifications: Vec<Verification>,
    /// The attributes of the `Verifies:` lines that follow a line of text
    /// rather than begin a paragraph, which rustdoc reads into the
    /// paragraph before them.
    pub joined: Vec<J>,
    /// Whether the ids read are all it says: every `Verifies:` line ends its
    /// list on its line -- with a full stop, or at its paragraph's end or
    /// before a line of another key, `Technique:` -- and every line of the
    /// documentation is a literal. A list that runs on into the next line,
    /// after a comma or none, or a documentation a macro writes, is not
    /// read whole; a rule for which an id unread may matter refuses it.
    pub whole: bool,
}

/// The trace as a reader of a test's failure needs it: syn's attributes
/// have no form of their own to show, so a joined line is shown by its
/// count.
impl<J> std::fmt::Debug for Trace<J> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Trace")
            .field("ids", &self.ids)
            .field("verifications", &self.verifications)
            .field("joined", &self.joined.len())
            .field("whole", &self.whole)
            .finish()
    }
}

/// What the documentation `attributes` of an item say it verifies.
#[must_use]
pub fn read<'a>(
    attributes: impl IntoIterator<Item = &'a syn::Attribute>,
) -> Trace<&'a syn::Attribute> {
    let documentation: Vec<(&syn::Attribute, Option<String>)> = attributes
        .into_iter()
        .filter_map(|attribute| {
            let syn::Meta::NameValue(pair) = &attribute.meta else {
                return None;
            };
            if !pair.path.is_ident("doc") {
                return None;
            }
            let text = match &pair.value {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(text),
                    ..
                }) => Some(text.value()),
                _ => None,
            };
            Some((attribute, text))
        })
        .collect();
    let trace = read_texts(documentation.iter().map(|(_, text)| text.as_deref()));
    Trace {
        ids: trace.ids,
        verifications: trace.verifications,
        joined: trace
            .joined
            .into_iter()
            .filter_map(|at| documentation.get(at).map(|(attribute, _)| *attribute))
            .collect(),
        whole: trace.whole,
    }
}

/// What a documentation says it verifies, given as the text of each of its
/// `doc` attributes in order -- none for one a macro writes, which is not
/// read at all -- each joined `Verifies:` line said by its attribute's
/// place among them.
///
/// ```
/// use atomos_conformance::trace::read_texts;
///
/// let trace = read_texts([
///     Some(" A plan is read whole."),
///     Some(""),
///     Some(" Verifies: REQ-CI-1. Technique: property. Oracle: relation."),
/// ]);
/// assert_eq!(trace.ids, ["REQ-CI-1"]);
/// assert_eq!(trace.verifications[0].techniques, ["property"]);
/// assert_eq!(trace.verifications[0].oracles, ["relation"]);
/// assert!(trace.whole && trace.joined.is_empty());
///
/// // A text a macro writes is not read, so the trace is not whole.
/// assert!(!read_texts([None, Some(" Verifies: REQ-CI-1.")]).whole);
/// ```
#[must_use]
pub fn read_texts<'t>(texts: impl IntoIterator<Item = Option<&'t str>>) -> Trace<usize> {
    let mut trace = Trace {
        ids: Vec::new(),
        verifications: Vec::new(),
        joined: Vec::new(),
        whole: true,
    };
    // Every line of the documentation, trimmed, for the judgement whether
    // each list ends on its line.
    let mut lines: Vec<String> = Vec::new();
    // Whether the next line begins a paragraph: the first does.
    let mut begins = true;
    for (at, text) in texts.into_iter().enumerate() {
        let Some(text) = text else {
            trace.whole = false;
            continue;
        };
        // Split, not lines: a blank `///` is one empty line, which ends a
        // paragraph.
        for line in text.split('\n') {
            let line = line.trim();
            if let Some(ids) = ids(line) {
                if !begins && trace.joined.last() != Some(&at) {
                    trace.joined.push(at);
                }
                trace.ids.extend(ids.into_iter().map(str::to_owned));
            }
            begins = line.is_empty();
            lines.push(line.to_owned());
        }
    }
    trace.whole = trace.whole && ended(&lines);
    trace.verifications = verifications(&lines);
    trace
}

/// What each `Verifies:` line of `lines`, each trimmed, says
/// ([`Trace::verifications`]): its ids, and the terms of the lists after
/// the `Technique:` and the `Oracle:` keys in the text from it to its
/// paragraph's end or the next `Verifies:` line ([`terms`]).
fn verifications(lines: &[String]) -> Vec<Verification> {
    let mut said = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let Some(ids) = ids(line) else {
            continue;
        };
        let text = std::iter::once(line)
            .chain(
                lines[at + 1..]
                    .iter()
                    .take_while(|line| !line.is_empty() && !line.starts_with("Verifies:")),
            )
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        said.push(Verification {
            ids: ids.into_iter().map(str::to_owned).collect(),
            techniques: terms(&text, TECHNIQUE, ORACLE),
            oracles: terms(&text, ORACLE, TECHNIQUE),
        });
    }
    said
}

/// The key of the list of a trace's techniques.
const TECHNIQUE: &str = "Technique:";

/// The key of the list of a trace's oracles.
const ORACLE: &str = "Oracle:";

/// The first term of each item of the list after `key` in `text`, in lower
/// case: up to the end of the list's sentence -- a full stop outside
/// parentheses -- or the `other` key, its items separated by commas outside
/// parentheses; none where `text` holds no `key`.
fn terms(text: &str, key: &str, other: &str) -> Vec<String> {
    text.split_once(key).map_or_else(Vec::new, |(_, listed)| {
        let listed = listed
            .split_once(other)
            .map_or(listed, |(listed, _)| listed);
        items(sentence(listed))
            .into_iter()
            .filter_map(|item| {
                let term: String = item
                    .chars()
                    .take_while(|character| character.is_ascii_alphanumeric() || *character == '-')
                    .collect::<String>()
                    .to_ascii_lowercase();
                (!term.is_empty()).then_some(term)
            })
            .collect()
    })
}

/// `text` up to the end of its first sentence: a full stop outside
/// parentheses that ends the text or stands before a space.
fn sentence(text: &str) -> &str {
    let mut depth = 0_usize;
    for (at, character) in text.char_indices() {
        match character {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            '.' if depth == 0
                && text[at + 1..]
                    .chars()
                    .next()
                    .is_none_or(char::is_whitespace) =>
            {
                return &text[..at];
            }
            _ => {}
        }
    }
    text
}

/// The items of `listed`, separated by commas outside parentheses, each
/// trimmed.
fn items(listed: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut depth = 0_usize;
    let mut start = 0;
    for (at, character) in listed.char_indices() {
        match character {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                items.push(listed[start..at].trim());
                start = at + 1;
            }
            _ => {}
        }
    }
    items.push(listed[start..].trim());
    items
}

/// The ids a line of documentation, trimmed, says are verified: none where
/// it is no `Verifies:` line; else each id after the key, separated by
/// commas, up to the end of its first sentence.
#[must_use]
pub fn ids(line: &str) -> Option<Vec<&str>> {
    let listed = line.strip_prefix("Verifies:")?;
    let listed = listed.split_once(". ").map_or(listed, |(listed, _)| listed);
    Some(
        listed
            .split(',')
            .map(|each| each.trim().trim_end_matches('.'))
            .filter(|each| !each.is_empty())
            .collect(),
    )
}

/// Whether every `Verifies:` line of `lines`, each trimmed, ends its list
/// on its line ([`Trace::whole`]).
fn ended(lines: &[String]) -> bool {
    lines.iter().enumerate().all(|(at, line)| {
        let Some(listed) = line.strip_prefix("Verifies:") else {
            return true;
        };
        let listed = listed.trim_end();
        if listed.contains(". ") || listed.ends_with('.') {
            return true;
        }
        !listed.ends_with(',')
            && lines.get(at + 1).is_none_or(|next| {
                next.is_empty()
                    || next.split_once(": ").is_some_and(|(key, _)| {
                        key.chars().next().is_some_and(char::is_uppercase)
                            && key.chars().all(char::is_alphabetic)
                    })
            })
    })
}

/// The id of the rule that the trace has its one form.
const ID: &str = "C-TRACE-2";

/// Where the rule reads: the Rust of the crates and of the fuzz targets.
const PLACES: &[&str] = &["crates/", "fuzz/targets/"];

/// The keys that name what a test holds in another form than the trace's,
/// each refused at its line.
const OTHER_KEYS: &[&str] = &["Requirement:", "Requirements:", "Holds:"];

/// The lines of `text`, from one, that a string literal of `tokens` spans
/// from an earlier line: the text of the literal, never a comment. A
/// documentation comment is a literal on its own line, and spans none.
fn within_literals(text: &str, tokens: crate::flat::Stream<'_>, within: &mut BTreeSet<usize>) {
    for token in tokens {
        match token {
            crate::flat::Token::Group(group) => within_literals(text, group.stream(), within),
            crate::flat::Token::Literal(literal) => {
                let span = literal.span();
                let start = span.start().line;
                let spanned = text
                    .get(span.byte_range())
                    .map_or(0, |literal| literal.matches('\n').count());
                within.extend(start + 1..=start + spanned);
            }
            crate::flat::Token::Ident(_) | crate::flat::Token::Punct(_) => {}
        }
    }
}

/// The comment `line` holds, trimmed, with whether it is documentation;
/// none where the line is no comment.
fn comment(line: &str) -> Option<(bool, &str)> {
    let line = line.trim_start();
    if let Some(text) = line
        .strip_prefix("///")
        .filter(|text| !text.starts_with('/'))
        .or_else(|| line.strip_prefix("//!"))
    {
        return Some((true, text.trim()));
    }
    line.strip_prefix("//").map(|text| (false, text.trim()))
}

/// The attributes `file` holds, each documentation attribute in its order,
/// with its line.
#[derive(Default)]
struct Documentation<'ast> {
    /// Each attribute of documentation and its line.
    lines: Vec<(usize, &'ast syn::Attribute)>,
    /// The attributes of the functions `proptest!` blocks declare, which
    /// the syntax tree holds as tokens alone.
    declared: Vec<syn::Attribute>,
}

impl<'ast> syn::visit::Visit<'ast> for Documentation<'ast> {
    fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
        if attribute.path().is_ident("doc") {
            let line = crate::syntax::place(attribute.pound_token.span).0;
            self.lines.push((line, attribute));
        }
    }

    fn visit_macro(&mut self, block: &'ast syn::Macro) {
        self.declared.extend(
            proptest_functions(block)
                .into_iter()
                .flat_map(|(attributes, _)| attributes),
        );
        syn::visit::visit_macro(self, block);
    }
}

/// The functions a `proptest!` block `block` declares, each after its
/// attributes: the one reading of such a block, for the trace's readers. A
/// macro that is no `proptest!`, or a block that is no list of functions,
/// declares none.
pub(crate) fn proptest_functions(block: &syn::Macro) -> Vec<(Vec<syn::Attribute>, syn::Ident)> {
    let proptest = block
        .path
        .segments
        .last()
        .is_some_and(|segment| segment.ident == "proptest");
    if !proptest {
        return Vec::new();
    }
    let declared = block.parse_body_with(|input: syn::parse::ParseStream<'_>| {
        let mut declared = Vec::new();
        while !input.is_empty() {
            let attributes = if input.peek(syn::Token![#]) && input.peek2(syn::token::Bracket) {
                input.call(syn::Attribute::parse_outer)?
            } else {
                Vec::new()
            };
            if input.peek(syn::Token![fn]) {
                input.parse::<syn::Token![fn]>()?;
                declared.push((attributes, input.parse::<syn::Ident>()?));
            } else if attributes.is_empty() {
                input.parse::<proc_macro2::TokenTree>()?;
            }
        }
        Ok(declared)
    });
    declared.unwrap_or_default()
}

/// Every place of the Rust file at `path` that writes a trace in another
/// form than the one.
fn refused(path: &str, bytes: &[u8]) -> Vec<Finding> {
    let finding = |line: usize, message: &str| Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message: message.to_owned(),
    };
    let (text, tokens) = match crate::syntax::lexed(path, bytes, ID) {
        Ok(read) => read,
        Err(unread) => return vec![unread],
    };
    let mut found = Vec::new();
    let mut within = BTreeSet::new();
    within_literals(text, tokens.stream(), &mut within);
    for (index, line) in text.lines().enumerate() {
        if within.contains(&(index + 1)) {
            continue;
        }
        let Some((documentation, said)) = comment(line) else {
            continue;
        };
        if OTHER_KEYS.iter().any(|key| said.starts_with(key)) {
            found.push(finding(
                index + 1,
                "names what it holds by another key than the trace's: a test says what it \
                 verifies in one form, a paragraph `Verifies: <id>` of its documentation \
                 (decision 0279, section 1), and says the rest in prose",
            ));
        } else if !documentation && said.starts_with("Verifies:") {
            found.push(finding(
                index + 1,
                "writes `Verifies:` in a plain comment, which no reader of the trace reads: write \
                 it as the documentation of the test it traces, a paragraph of its own",
            ));
        }
    }
    let file = match crate::syntax::read(path, bytes, ID) {
        Ok(file) => file,
        Err(unread) => {
            found.push(unread);
            return found;
        }
    };
    let mut documentation = Documentation::default();
    syn::visit::Visit::visit_file(&mut documentation, &file);
    let Documentation {
        mut lines,
        declared,
    } = documentation;
    lines.extend(
        declared
            .iter()
            .filter(|attribute| attribute.path().is_ident("doc"))
            .map(|attribute| {
                (
                    crate::syntax::place(attribute.pound_token.span).0,
                    attribute,
                )
            }),
    );
    lines.sort_by_key(|(line, _)| *line);
    // One item's documentation is a run of attributes on lines one after
    // another.
    let mut runs: Vec<Vec<(usize, &syn::Attribute)>> = Vec::new();
    for (line, attribute) in lines {
        match runs.last_mut() {
            Some(run) if run.last().is_some_and(|(last, _)| *last + 1 == line) => {
                run.push((line, attribute));
            }
            _ => runs.push(vec![(line, attribute)]),
        }
    }
    for run in runs {
        let trace = read(run.iter().map(|(_, attribute)| *attribute));
        for joined in trace.joined {
            let line = crate::syntax::place(joined.pound_token.span).0;
            found.push(finding(
                line,
                "joins its `Verifies:` line to the paragraph before it, which rustdoc reads it \
                 into: begin its own paragraph, a blank documentation line before it",
            ));
        }
    }
    found.sort_by_key(|finding| finding.line);
    found
}

/// Every place of `tree` that writes a trace in another form than the one.
fn check(tree: &Tree) -> Vec<Finding> {
    tree.under(PLACES)
        .filter(|(path, _)| crate::syntax::is_rust(path))
        .flat_map(|(path, bytes)| refused(path, bytes))
        .collect()
}

/// The rule that the trace has its one form.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a test says what it verifies in one form, a paragraph `Verifies: <id>` of its \
                documentation: never by another key, never in a plain comment, never joined to \
                the paragraph before it",
    verifies: &["REQ-CI-461"],
    reads: Reads::Rust,
    // Positive (decision 0279, section 2): every trace read is of the one
    // form the reader takes.
    class: Class::Positive,
    set: Set::Lint,
    // A file's: each finding lies in the file it is about.
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a requirement by another key, in documentation and in a plain comment",
            files: &[(
                "crates/a/tests/a.rs",
                "/// Requirement: a thing holds.\n#[test]\nfn a() {\n    // Holds: REQ-CI-1.\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/a/tests/a.rs",
                    line: 1,
                    says: "names what it holds by another key than the trace's",
                },
                Expected {
                    path: "crates/a/tests/a.rs",
                    line: 4,
                    says: "names what it holds by another key than the trace's",
                },
            ]),
        },
        Breaker {
            name: "a trace in a plain comment",
            files: &[(
                "crates/a/src/lib.rs",
                "#[cfg(test)]\nmod tests {\n    // Verifies: REQ-CI-1.\n    #[test]\n    fn a() {}\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/src/lib.rs",
                line: 3,
                says: "writes `Verifies:` in a plain comment",
            }]),
        },
        Breaker {
            name: "a trace joined to the summary",
            files: &[(
                "fuzz/targets/a.rs",
                "//! Fuzzes a.\n//! Verifies: REQ-CI-1.\n\n/// A test.\n///\n/// Verifies: REQ-CI-2.\n#[test]\nfn a() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/a.rs",
                line: 2,
                says: "joins its `Verifies:` line to the paragraph before it",
            }]),
        },
        Breaker {
            name: "a trace joined to the summary of a test a proptest block declares",
            files: &[(
                "crates/a/tests/a.rs",
                "proptest! {\n    #![proptest_config(configuration())]\n\n    /// A property.\n    \
                 /// Verifies: REQ-CI-1.\n    #[test]\n    fn joined_fixture_property(x in 0..4u8) {}\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/tests/a.rs",
                line: 5,
                says: "joins its `Verifies:` line to the paragraph before it",
            }]),
        },
        Breaker {
            name: "a Rust file that does not lex",
            files: &[("crates/a/tests/unlexed.rs", "fn f() { \"open }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/a/tests/unlexed.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a Rust file that lexes and does not parse, after a line of another key",
            files: &[(
                "crates/a/tests/unparsed.rs",
                "// Requirement: REQ-CI-1.\nfn ;\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/a/tests/unparsed.rs",
                    line: 1,
                    says: "names what it holds by another key than the trace's",
                },
                Expected {
                    path: "crates/a/tests/unparsed.rs",
                    line: 0,
                    says: "is no Rust the rule can read",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "traces of the one form, and the keys as the data of a string",
        files: &[(
            "crates/a/tests/a.rs",
            "/// A test.\n///\n/// Verifies: REQ-CI-1. Technique: partition. Oracle: specification.\n\
             #[test]\nfn a() {\n    let case = \"\n// Requirement: a fixture's line.\n// Verifies: REQ-CI-3.\n\";\n    \
             // The requirement is said in prose.\n}\n",
        )],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Trace, ids, read};

    /// The attributes of a function whose documentation is `doc`, as the
    /// compiler reads `///` lines.
    fn function(doc: &str) -> syn::ItemFn {
        let mut source = String::new();
        for line in doc.lines() {
            source.push_str("///");
            source.push_str(line);
            source.push('\n');
        }
        source.push_str("#[test]\nfn a() {}\n");
        syn::parse_str(&source).expect("a function")
    }

    /// Verifies: REQ-CI-461. Technique: syntax -- each production of the
    /// line, the key, its ids, their separator and the sentence's end, and
    /// each mutated once: another key, the key in lower case or not first.
    /// Oracle: specification (decision 0279, section 1: one trace form, its
    /// ids up to the first sentence's end).
    #[test]
    fn a_verifies_line_names_its_ids_up_to_its_first_sentence_s_end() {
        assert_eq!(ids("Verifies: REQ-CI-8"), Some(vec!["REQ-CI-8"]));
        assert_eq!(
            ids("Verifies: REQ-CI-8, C-UNSAFE-2. Technique: exhaustive."),
            Some(vec!["REQ-CI-8", "C-UNSAFE-2"])
        );
        assert_eq!(ids("Verifies: STD-HYG-10."), Some(vec!["STD-HYG-10"]));
        assert_eq!(ids("Verifies:"), Some(vec![]));
        assert_eq!(ids("Verifies: A-1,, B-2"), Some(vec!["A-1", "B-2"]));
        for line in [
            "Holds: C-A-1",
            "Requirement: REQ-CI-1",
            "verifies: A-1",
            "A Verifies: A-1",
            "",
        ] {
            assert_eq!(ids(line), None, "{line:?}");
        }
    }

    /// Verifies: REQ-CI-461. Technique: equivalence partitioning over a
    /// documentation's paragraphs and its writers. Oracle: specification
    /// (the trace line a paragraph of its own; a list read whole only where
    /// it ends on its line and every line is a literal).
    #[test]
    fn a_trace_is_read_whole_only_where_each_list_ends_on_its_line() {
        let read_of = |doc: &str| {
            let function = function(doc);
            let Trace {
                ids, joined, whole, ..
            } = read(&function.attrs);
            (ids, joined.len(), whole)
        };
        assert_eq!(
            read_of(" A test.\n\n Verifies: A-1, B-2\n"),
            (vec!["A-1".to_owned(), "B-2".to_owned()], 0, true)
        );
        // Joined to the paragraph before it.
        assert_eq!(
            read_of(" A test.\n Verifies: A-1.\n"),
            (vec!["A-1".to_owned()], 1, true)
        );
        // Another key after it ends the list; a comma or a line of text
        // carries it on.
        assert!(read_of(" Verifies: A-1\n Technique: exhaustive.\n").2);
        assert!(!read_of(" Verifies: A-1,\n B-2\n").2);
        assert!(!read_of(" Verifies: A-1\n and B-2\n").2);
        assert_eq!(read_of(" No trace.\n"), (vec![], 0, true));
        // A documentation a macro writes.
        let written: syn::ItemFn = syn::parse_str(
            "/// Verifies: A-1.\n#[doc = concat!(\"Verifies: \", \"B-2\")]\n#[test]\nfn a() {}\n",
        )
        .expect("a function");
        let trace = read(&written.attrs);
        assert_eq!(
            format!("{trace:?}"),
            "Trace { ids: [\"A-1\"], verifications: [Verification { ids: [\"A-1\"], techniques: [], \
             oracles: [] }], joined: 0, whole: false }"
        );
        assert_eq!((trace.ids, trace.whole), (vec!["A-1".to_owned()], false));
    }

    /// Verifies: REQ-CI-475. Technique: partition -- an item that is a
    /// technique's name alone, with a parenthesis, with words after it, in
    /// capitals, joined to another word by a hyphen, a phrase that only
    /// paraphrases one; a list ended by a full stop, by `Oracle:`, run on
    /// over the paragraph's next line, and a paragraph without the key.
    /// Oracle: specification (CONTRIBUTING §7a rules 4 and 6: the techniques
    /// written by rule 6's names, separated by `, ` on the trace's line).
    #[test]
    fn the_techniques_are_the_first_terms_of_the_items_after_the_key() {
        let techniques_of = |doc: &str| {
            read(&function(doc).attrs)
                .verifications
                .into_iter()
                .flat_map(|verification| verification.techniques)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            techniques_of(
                " Verifies: A-1. Technique: partition (a, b), Boundary value analysis, \
                 decision-table. Oracle: specification.\n"
            ),
            ["partition", "boundary", "decision-table"]
        );
        assert_eq!(
            techniques_of(" Verifies: A-1. Technique: property-based Oracle: invariant\n"),
            ["property-based"]
        );
        assert_eq!(
            techniques_of(" Verifies: A-1, B-2. Technique: exhaustive,\n metamorphic.\n"),
            ["exhaustive", "metamorphic"]
        );
        assert_eq!(
            techniques_of(" Verifies: A-1.\n Technique: equivalence partitioning.\n"),
            ["equivalence"]
        );
        // Another paragraph's key, and a paragraph without one.
        assert_eq!(
            techniques_of(" Verifies: A-1.\n\n Technique: partition.\n"),
            Vec::<String>::new()
        );
        assert_eq!(
            techniques_of(" A test.\n\n Technique: partition.\n"),
            Vec::<String>::new()
        );
        assert_eq!(
            techniques_of(" Verifies: A-1. Technique: , (x), syntax\n"),
            ["syntax"]
        );
        // A full stop within parentheses ends no sentence.
        assert_eq!(
            techniques_of(" Verifies: A-1. Technique: partition (e.g. a, b), boundary.\n"),
            ["partition", "boundary"]
        );
    }

    /// Verifies: REQ-CI-473. Technique: partition (an oracle by its word
    /// alone, in capitals, with a parenthesis; a list ended by a full stop
    /// or by `Technique:`; two oracles; none; a word of no oracle; another
    /// paragraph's).
    /// Oracle: specification (CONTRIBUTING §7a rules 4 and 7: a trace names
    /// the oracle that decides its test, read as its techniques are).
    #[test]
    fn the_oracles_are_the_first_terms_of_the_items_after_their_key() {
        let oracles_of = |doc: &str| {
            read(&function(doc).attrs)
                .verifications
                .into_iter()
                .flat_map(|verification| verification.oracles)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            oracles_of(" Verifies: A-1. Technique: partition. Oracle: specification.\n"),
            ["specification"]
        );
        assert_eq!(
            oracles_of(
                " Verifies: A-1. Oracle: Relation (a round trip, both ways) Technique: property\n"
            ),
            ["relation"]
        );
        assert_eq!(
            oracles_of(
                " Verifies: A-1. Technique: partition.\n Oracle: specification, reference.\n"
            ),
            ["specification", "reference"]
        );
        assert_eq!(
            oracles_of(" Verifies: A-1. Technique: partition. Oracle: the requirement's row.\n"),
            ["the"]
        );
        assert_eq!(
            oracles_of(" Verifies: A-1. Technique: partition.\n"),
            Vec::<String>::new()
        );
        assert_eq!(
            oracles_of(" Verifies: A-1.\n\n Oracle: invariant.\n"),
            Vec::<String>::new()
        );
    }

    /// Verifies: REQ-CI-475. Technique: partition -- two `Verifies:` lines
    /// in two paragraphs, two in one, one without a `Technique:` list.
    /// Oracle: specification (CONTRIBUTING §7a rule 4: the techniques on a
    /// trace's line are those of its ids).
    #[test]
    fn each_line_s_techniques_are_its_own_ids_alone() {
        let said = |doc: &str| {
            read(&function(doc).attrs)
                .verifications
                .into_iter()
                .map(|verification| (verification.ids, verification.techniques))
                .collect::<Vec<_>>()
        };
        let pair = |ids: &[&str], techniques: &[&str]| {
            (
                ids.iter().map(|id| (*id).to_owned()).collect::<Vec<_>>(),
                techniques
                    .iter()
                    .map(|technique| (*technique).to_owned())
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(
            said(" Verifies: A-1. Technique: partition.\n\n Verifies: B-2. Technique: boundary.\n"),
            [
                pair(&["A-1"], &["partition"]),
                pair(&["B-2"], &["boundary"])
            ]
        );
        assert_eq!(
            said(" Verifies: A-1. Technique: partition.\n Verifies: B-2.\n"),
            [pair(&["A-1"], &["partition"]), pair(&["B-2"], &[])]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-475. Technique: property. Oracle: invariant:
        /// the techniques written after the key, separated by `, `, each
        /// with any words after it, are the techniques read, in order.
        #[test]
        fn the_techniques_written_are_the_techniques_read(
            written in proptest::collection::vec("[a-z]{1,8}(-[a-z]{1,8})?", 1..5),
            after in proptest::collection::vec("( [a-z]{1,6}){0,3}", 5),
        ) {
            let listed: Vec<String> = written
                .iter()
                .zip(&after)
                .map(|(technique, words)| format!("{technique}{words}"))
                .collect();
            let doc = format!(" Verifies: A-1. Technique: {}. Oracle: relation.\n", listed.join(", "));
            let said = read(&function(&doc).attrs).verifications;
            prop_assert_eq!(said.len(), 1);
            prop_assert_eq!(&said[0].techniques, &written);
        }

        /// Verifies: REQ-CI-461. Technique: property. Oracle:
        /// invariant: the ids written in the one form, separated by commas,
        /// are the ids read, in order, whatever the sentence after them.
        #[test]
        fn the_ids_written_are_the_ids_read(
            written in proptest::collection::vec("[A-Z]{1,4}-[A-Z]{1,6}-[1-9][0-9]{0,3}", 1..6),
            after in "[A-Za-z ]{0,30}",
        ) {
            let line = format!("Verifies: {}. {after}", written.join(", "));
            prop_assert_eq!(ids(&line), Some(written.iter().map(String::as_str).collect()));
        }

        /// Verifies: REQ-CI-461. Technique: property. Oracle:
        /// invariant: any line is read without a panic, and a line that does
        /// not begin with the key names nothing.
        #[test]
        fn any_line_is_read_and_only_the_key_s_name_ids(line in "\\PC{0,60}") {
            prop_assert!(ids(&line).is_none() || line.starts_with("Verifies:"));
        }
    }
}
