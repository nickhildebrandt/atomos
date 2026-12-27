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
//! The techniques a test's inputs were chosen by are read for each
//! `Verifies:` line, from its paragraph after its ids, up to the next such
//! line: `Technique:` and a list separated by `, ` up to its sentence's end
//! (CONTRIBUTING §7a rule 4), the techniques of that line's ids alone. Each item names the
//! technique its first term is -- `partition (a, b)` and `boundary value
//! analysis` name `partition` and `boundary` -- written as rule 6's table
//! writes it, so that `equivalence partitioning` names none: the
//! traceability check (C-TRACE-2) holds a requirement's techniques to the
//! table's names, and prose names nothing it can count.

/// What one `Verifies:` line says: its ids, and the techniques of the
/// `Technique:` list that follows them in its paragraph, before the next
/// `Verifies:` line -- the first term of each item, in lower case, in the
/// order written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    /// The ids the line names.
    pub ids: Vec<String>,
    /// The techniques it names for them.
    pub techniques: Vec<String>,
}

/// What an item's documentation says it verifies.
pub struct Trace<'a> {
    /// The ids its `Verifies:` lines name, in the order written.
    pub ids: Vec<String>,
    /// Each `Verifies:` line's ids, with the techniques its `Technique:`
    /// list names, in the order written.
    pub verifications: Vec<Verification>,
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
            .field("verifications", &self.verifications)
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
        verifications: Vec::new(),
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
    trace.verifications = verifications(&lines);
    trace
}

/// What each `Verifies:` line of `lines`, each trimmed, says
/// ([`Trace::verifications`]): its ids, and the techniques of the list after
/// the `Technique:` key in the text from it to its paragraph's end or the
/// next `Verifies:` line, up to the end of the list's sentence -- a full
/// stop outside parentheses -- or an `Oracle:` key, its items separated by
/// commas outside parentheses, each item's first term.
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
        let techniques = text
            .split_once("Technique:")
            .map_or_else(Vec::new, |(_, listed)| {
                let listed = listed
                    .split_once("Oracle:")
                    .map_or(listed, |(listed, _)| listed);
                items(sentence(listed))
                    .into_iter()
                    .filter_map(|item| {
                        let term: String = item
                            .chars()
                            .take_while(|character| {
                                character.is_ascii_alphanumeric() || *character == '-'
                            })
                            .collect::<String>()
                            .to_ascii_lowercase();
                        (!term.is_empty()).then_some(term)
                    })
                    .collect()
            });
        said.push(Verification {
            ids: ids.into_iter().map(str::to_owned).collect(),
            techniques,
        });
    }
    said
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
            "Trace { ids: [\"A-1\"], verifications: [Verification { ids: [\"A-1\"], techniques: [] }], \
             joined: 0, whole: false }"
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
