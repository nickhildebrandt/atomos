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

/// What an item's documentation says it verifies.
pub struct Trace<'a> {
    /// The ids its `Verifies:` lines name, in the order written.
    pub ids: Vec<String>,
    /// The attributes of the `Verifies:` lines that follow a line of text
    /// rather than begin a paragraph, which rustdoc reads into the
    /// paragraph before them.
    pub joined: Vec<&'a syn::Attribute>,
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
impl std::fmt::Debug for Trace<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Trace")
            .field("ids", &self.ids)
            .field("joined", &self.joined.len())
            .field("whole", &self.whole)
            .finish()
    }
}

/// What the documentation `attributes` of an item say it verifies.
#[must_use]
pub fn read(attributes: &[syn::Attribute]) -> Trace<'_> {
    let mut trace = Trace {
        ids: Vec::new(),
        joined: Vec::new(),
        whole: true,
    };
    // Every line of the documentation, trimmed, for the judgement whether
    // each list ends on its line.
    let mut lines: Vec<String> = Vec::new();
    // Whether the next line begins a paragraph: the first does.
    let mut begins = true;
    for attribute in attributes {
        let syn::Meta::NameValue(pair) = &attribute.meta else {
            continue;
        };
        if !pair.path.is_ident("doc") {
            continue;
        }
        let syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(text),
            ..
        }) = &pair.value
        else {
            // A documentation a macro writes is not read at all.
            trace.whole = false;
            continue;
        };
        // Split, not lines: a blank `///` is one empty line, which ends a
        // paragraph.
        for line in text.value().split('\n') {
            let line = line.trim();
            if let Some(ids) = ids(line) {
                if !begins {
                    trace.joined.push(attribute);
                }
                trace.ids.extend(ids.into_iter().map(str::to_owned));
            }
            begins = line.is_empty();
            lines.push(line.to_owned());
        }
    }
    trace.whole = trace.whole && ended(&lines);
    trace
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

    /// Verifies: REQ-CI-461. Technique: equivalence partitioning over the
    /// line's forms. Oracle: specification (decision 0279, section 1: one
    /// trace form, its ids up to the first sentence's end).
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
            let Trace { ids, joined, whole } = read(&function.attrs);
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
            "Trace { ids: [\"A-1\"], joined: 0, whole: false }"
        );
        assert_eq!((trace.ids, trace.whole), (vec!["A-1".to_owned()], false));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-461. Technique: property-based. Oracle:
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

        /// Verifies: REQ-CI-461. Technique: property-based. Oracle:
        /// invariant: any line is read without a panic, and a line that does
        /// not begin with the key names nothing.
        #[test]
        fn any_line_is_read_and_only_the_key_s_name_ids(line in "\\PC{0,60}") {
            prop_assert!(ids(&line).is_none() || line.starts_with("Verifies:"));
        }
    }
}
