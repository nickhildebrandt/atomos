// SPDX-License-Identifier: Apache-2.0

//! One number, one rule: the rulebook's numbered rules.
//!
//! A numbered rule of the rulebook is an ordered list's item at the start
//! of a line, outside a fence, its text opening with its title in bold (in
//! italics once withdrawn); its number is its id within its paragraph --
//! the `## ` heading it stands under, `§5d` for
//! `## §5d Code structure and conventions` -- and is never given twice, as
//! an exception of §15 keeps its number. The ids of the indices -- the
//! questions, the decisions, the measurements and the roadmap -- are the
//! `ids` rule's.

use std::collections::BTreeMap;

use super::{RULEBOOK, document, finding, leading_digits, prose};
use crate::{Finding, Tree};

/// Every finding of the rulebook's numbered rules.
pub(super) fn check(tree: &Tree) -> Vec<Finding> {
    match document(tree, RULEBOOK) {
        Ok(text) => numbered(text).1,
        Err(missing) => vec![missing],
    }
}

/// The id of the paragraph a `## ` heading opens: its `§` number, or the
/// heading's words where it has none.
fn paragraph(heading: &str) -> &str {
    let words = heading.trim_start_matches('#').trim();
    if words.starts_with('§') {
        words.split_whitespace().next().unwrap_or(words)
    } else {
        words
    }
}

/// The number of the numbered rule `line` starts, if it starts one: an
/// ordered list's item whose text opens with its title in bold, or a
/// withdrawn one's in italics. A list of steps within a rule's text, its
/// items plain, numbers no rule.
fn rule_number(line: &str) -> Option<&str> {
    let digits = leading_digits(line);
    (!digits.is_empty() && line[digits.len()..].starts_with(". *")).then_some(digits)
}

/// Every numbered rule of the rulebook `text`, by its paragraph's id and
/// its number, at the line it starts on -- the first of each -- and the
/// findings of each given again.
pub(super) fn numbered(text: &str) -> (BTreeMap<(String, String), usize>, Vec<Finding>) {
    let mut rules = BTreeMap::new();
    let mut findings = Vec::new();
    let mut current = String::new();
    for (number, line) in prose(text) {
        if line.starts_with("## ") {
            paragraph(line).clone_into(&mut current);
            continue;
        }
        let Some(rule) = rule_number(line) else {
            continue;
        };
        if let Some(&before) = rules.get(&(current.clone(), rule.to_owned())) {
            findings.push(finding(
                RULEBOOK,
                number,
                format!(
                    "{current} numbers a rule {rule} at line {before} too: the older of the \
                     two keeps its number, the newer takes the next free one of its paragraph, \
                     and each reference is mended to the rule it means"
                ),
            ));
        } else {
            rules.insert((current.clone(), rule.to_owned()), number);
        }
    }
    (rules, findings)
}

#[cfg(test)]
mod tests {
    use super::{check, numbered, paragraph};
    use crate::Tree;

    /// Technique: partition of headings and list items, a fence and a list
    /// of plain steps among them. Oracle: the `CommonMark` specification --
    /// an ordered list item is digits, a dot and a space at the line's
    /// start, and a fence's lines are code -- and CONTRIBUTING §8: a rule
    /// opens with its title in bold, or in italics once withdrawn.
    #[test]
    fn a_numbered_rule_is_one_of_its_paragraph_and_unique_there() {
        assert_eq!(paragraph("## §5d Code structure"), "§5d");
        assert_eq!(
            paragraph("## When this document is silent"),
            "When this document is silent"
        );
        let text = "## §5d A\n\n1. **one**\n2. *two*\n```\n1. **code**\n```\n  3. **indented**\n\
                    10.5 **no**\n1. a step\n## §15 B\n\n1. **first**\n## §5d A again\n\n\
                    2. **twice**\n";
        let (found, twice) = numbered(text);
        assert_eq!(found.len(), 3);
        assert_eq!(found[&("§5d".to_owned(), "2".to_owned())], 4);
        assert_eq!(found[&("§15".to_owned(), "1".to_owned())], 13);
        assert_eq!(twice.len(), 1);
        assert_eq!(twice[0].line, 16);
        assert!(
            twice[0]
                .message
                .starts_with("§5d numbers a rule 2 at line 4 too")
        );
    }

    /// Technique: the rulebook absent. Oracle: §10, a place a check reads
    /// that is not there fails the check.
    #[test]
    fn the_rulebook_missing_is_a_finding_of_its_own() {
        let paths: Vec<String> = check(&Tree::new())
            .into_iter()
            .map(|finding| finding.path)
            .collect();
        assert_eq!(paths, ["CONTRIBUTING.md"]);
    }
}
