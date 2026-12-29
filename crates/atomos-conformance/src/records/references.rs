// SPDX-License-Identifier: Apache-2.0

//! Every reference to a decision or a numbered rule resolves.
//!
//! A decision is named in three ways, and each is read wherever the rule
//! reads but in its own cases:
//!
//! - **by its number**: `decision 0125`, `decisions 0120 and 0131`, a list
//!   apart by commas, `and`, `or` and `to`, the words apart by white space
//!   and the leaders a comment's line opens with (`decision\n//! 0225`) --
//!   the number one of a record of `docs/decisions/`;
//! - **by a link to its file**, `decisions/NNNN-slug.md`, and within
//!   `docs/decisions/` by its file's name alone, `](NNNN-slug.md`: in a
//!   Markdown page the file itself, which a reader follows; elsewhere --
//!   a fixture's path, a test's -- its number.
//!
//! A numbered rule of the rulebook is named as `§5d rule 39`, `§5d rules 9
//! and 20`, and as `§15.17`, §15's form; where the rulebook's paragraph of
//! that id numbers its rules, it must number that one. A `§15.N` with a part
//! after it, `§15.5.21`, is another document's section -- RFC 9110's -- and
//! no reference of the rulebook's; nor is a rule of a paragraph that numbers
//! none, which only another document can mean.

use std::collections::{BTreeMap, BTreeSet};

use super::decisions::{Records, number_of};
use super::{
    DECISIONS, MEASURED, OWN, PLACES, RULEBOOK, document, finding, leading_digits, line_of,
    numbered,
};
use crate::{Finding, Tree};

/// What may stand between two words of a reference: white space and the
/// leaders a comment's line opens with, at least one white space.
fn gap(text: &str) -> Option<usize> {
    let end = text
        .find(|character: char| !(character.is_whitespace() || "/!#*>".contains(character)))
        .unwrap_or(text.len());
    text[..end].contains(char::is_whitespace).then_some(end)
}

/// The number `text` begins with, if it is exactly `width` digits -- not
/// a longer run, and not a date's year, a dash after it -- or, for no
/// `width`, one to three digits.
fn number(text: &str, width: Option<usize>) -> Option<&str> {
    let digits = leading_digits(text);
    let fits = match width {
        Some(width) => digits.len() == width && !text[width..].starts_with('-'),
        None => (1..=3).contains(&digits.len()),
    };
    fits.then_some(digits)
}

/// Whether what follows a number joined by a comma alone, `rest`, lets it
/// be the list's: punctuation, the text's end, or the list's next word --
/// never a word of the sentence, as in `decision 0059, 2026 saw`.
fn ends_an_item(rest: &str) -> bool {
    let Some(space) = gap(rest) else {
        return !rest.starts_with(char::is_alphanumeric);
    };
    let after = &rest[space..];
    !after.starts_with(char::is_alphanumeric)
        || ["and", "or", "to"]
            .into_iter()
            .any(|word| after.starts_with(word) && gap(&after[word.len()..]).is_some())
}

/// The numbers of a list that `text` begins with, after its first: each
/// apart from the one before by a comma, `and`, `or` or `to`, or a comma
/// and one of them; a number after a comma alone only where it
/// [`ends_an_item`].
fn more(text: &str, width: Option<usize>) -> Vec<(usize, &str)> {
    let mut numbers = Vec::new();
    let mut at = 0;
    loop {
        let mut next = at;
        let comma = text[next..].starts_with(',');
        if comma {
            next += 1;
        }
        if let Some(space) = gap(&text[next..]) {
            next += space;
        } else if !comma {
            break;
        }
        let word = ["and", "or", "to"].into_iter().find(|word| {
            text[next..].starts_with(word) && gap(&text[next + word.len()..]).is_some()
        });
        if let Some(word) = word {
            next += word.len();
            next += gap(&text[next..]).unwrap_or(0);
        } else if !comma {
            break;
        }
        let Some(found) = number(&text[next..], width) else {
            break;
        };
        if word.is_none() && !ends_an_item(&text[next + found.len()..]) {
            break;
        }
        numbers.push((next, found));
        at = next + found.len();
    }
    numbers
}

/// Each decision `text` names by its number, at its offset.
fn named_decisions(text: &str) -> Vec<(usize, &str)> {
    let mut named = Vec::new();
    for (at, _) in text.match_indices("ecision") {
        let Some(first) = at.checked_sub(1) else {
            continue;
        };
        if !matches!(text.as_bytes()[first], b'd' | b'D')
            || first.checked_sub(1).is_some_and(|before| {
                text.as_bytes()[before].is_ascii_alphanumeric() || text.as_bytes()[before] == b'_'
            })
        {
            continue;
        }
        let mut next = at + "ecision".len();
        if text[next..].starts_with('s') {
            next += 1;
        }
        let Some(space) = gap(&text[next..]) else {
            continue;
        };
        next += space;
        let Some(found) = number(&text[next..], Some(4)) else {
            continue;
        };
        named.push((next, found));
        let after = next + found.len();
        named.extend(
            more(&text[after..], Some(4))
                .into_iter()
                .map(|(offset, found)| (after + offset, found)),
        );
    }
    named
}

/// Each record's file `text` links to, at its offset: the name after
/// `decisions/`, and in a record's own directory after `](`.
fn linked_files<'a>(text: &'a str, path: &str) -> Vec<(usize, &'a str)> {
    let mut openings = vec!["decisions/"];
    if path.starts_with(DECISIONS) {
        openings.push("](");
    }
    let mut linked = Vec::new();
    for opening in openings {
        for (at, _) in text.match_indices(opening) {
            let start = at + opening.len();
            let rest = &text[start..];
            if leading_digits(rest).len() != 4 || !rest[4..].starts_with('-') {
                continue;
            }
            let end = rest
                .find(|character: char| {
                    !(character.is_ascii_alphanumeric() || "-_".contains(character))
                })
                .unwrap_or(rest.len());
            if rest[end..].starts_with(".md") {
                linked.push((start, &rest[..end + 3]));
            }
        }
    }
    linked
}

/// Each numbered rule `text` names, at its offset: the paragraph's id and
/// the number.
fn named_rules(text: &str) -> Vec<(usize, String, &str)> {
    let mut named = Vec::new();
    for (at, _) in text.match_indices('§') {
        let start = at + '§'.len_utf8();
        let rest = &text[start..];
        let digits = leading_digits(rest);
        if digits.is_empty() {
            continue;
        }
        let mut id_end = digits.len();
        if rest[id_end..].starts_with(|letter: char| letter.is_ascii_lowercase()) {
            id_end += 1;
        }
        let id = format!("§{}", &rest[..id_end]);
        if digits == "15"
            && id_end == 2
            && let Some(part) = rest[2..].strip_prefix('.')
            && let Some(found) = number(part, None)
            && !part[found.len()..].starts_with(|next: char| next.is_ascii_digit())
            && !part[found.len()..]
                .strip_prefix('.')
                .is_some_and(|further| further.starts_with(|next: char| next.is_ascii_digit()))
        {
            named.push((start + 3, id.clone(), found));
        }
        let mut next = id_end;
        if rest[next..].starts_with("'s") {
            next += "'s".len();
        } else if let Some(target) = rest[next..].strip_prefix("](")
            && let Some(close) = target.find(')')
        {
            // `[§5d](CONTRIBUTING.md#...) rule 47`: the link's text the id.
            next += "](".len() + close + 1;
        }
        let Some(space) = gap(&rest[next..]) else {
            continue;
        };
        next += space;
        let Some(word) = ["rules", "rule"]
            .into_iter()
            .find(|word| rest[next..].starts_with(word))
        else {
            continue;
        };
        next += word.len();
        let Some(space) = gap(&rest[next..]) else {
            continue;
        };
        next += space;
        let Some(found) = number(&rest[next..], None) else {
            continue;
        };
        named.push((start + next, id.clone(), found));
        let after = next + found.len();
        named.extend(
            more(&rest[after..], None)
                .into_iter()
                .map(|(offset, found)| (start + after + offset, id.clone(), found)),
        );
    }
    named
}

/// Every finding of a reference that resolves to nothing.
pub(super) fn check(tree: &Tree, records: &Records, findings: &mut Vec<Finding>) {
    let rules: BTreeSet<(String, String)> = match document(tree, RULEBOOK) {
        Ok(text) => numbered::numbered(text).0.into_keys().collect(),
        Err(_) => BTreeSet::new(),
    };
    let paragraphs: BTreeSet<&str> = rules.iter().map(|(id, _)| id.as_str()).collect();
    let files: BTreeMap<&str, &str> = records
        .iter()
        .map(|(number, record)| (record.file.as_str(), number.as_str()))
        .collect();
    for (path, bytes) in tree.under(PLACES) {
        if path.starts_with(OWN) || path == MEASURED || bytes.contains(&0) {
            continue;
        }
        let text = String::from_utf8_lossy(bytes);
        for (at, named) in named_decisions(&text) {
            if !records.contains_key(named) {
                findings.push(finding(
                    path,
                    line_of(&text, at),
                    format!(
                        "names decision {named}, which is no record of {DECISIONS}: name one that \
                         is, or the roadmap row the work waits in"
                    ),
                ));
            }
        }
        for (at, file) in linked_files(&text, path) {
            let page = std::path::Path::new(path)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("md"));
            let resolves = if page {
                files.contains_key(file)
            } else {
                number_of(file).is_some_and(|number| records.contains_key(number))
            };
            if !resolves {
                findings.push(finding(
                    path,
                    line_of(&text, at),
                    format!("links to {file}, which is no record of {DECISIONS}"),
                ));
            }
        }
        for (at, id, rule) in named_rules(&text) {
            if paragraphs.contains(id.as_str()) && !rules.contains(&(id.clone(), rule.to_owned())) {
                findings.push(finding(
                    path,
                    line_of(&text, at),
                    format!(
                        "names {id} rule {rule}, which is no numbered rule of {id} in {RULEBOOK}"
                    ),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{check, gap, linked_files, more, named_decisions, named_rules, number};
    use crate::Tree;
    use crate::records::decisions;

    /// Technique: partition of a link's place -- a page, which a reader
    /// follows, and a fixture's path, which only names a number -- each with
    /// a file that is there, a slug that is not and a number that is not.
    /// Oracle: CONTRIBUTING §8 -- a page's link is the record's file itself,
    /// elsewhere its number.
    #[test]
    fn a_page_links_the_file_itself_and_a_fixture_its_number() {
        let mut tree = Tree::new();
        tree.insert(
            "docs/decisions/0001-first.md",
            "# 0001\n\n**Status:** accepted\n",
        );
        let links = "decisions/0001-first.md decisions/0001-x.md decisions/0002-x.md\n";
        tree.insert("docs/a.md", links);
        tree.insert("crates/x/tests/a.rs", links);
        tree.insert("crates/x/tests/b.bin", b"decisions/0002-x.md\0".to_vec());
        let mut findings = Vec::new();
        let records = decisions::read(&tree, &mut findings);
        check(&tree, &records, &mut findings);
        let said: Vec<String> = findings
            .iter()
            .filter(|finding| finding.line > 0)
            .map(|finding| format!("{}:{}: {}", finding.path, finding.line, finding.message))
            .collect();
        assert_eq!(
            said,
            [
                "crates/x/tests/a.rs:1: links to 0002-x.md, which is no record of docs/decisions/",
                "docs/a.md:1: links to 0001-x.md, which is no record of docs/decisions/",
                "docs/a.md:1: links to 0002-x.md, which is no record of docs/decisions/",
            ]
        );
    }

    /// Technique: partition of a file's place -- the measured times'
    /// table, whose words are keys a program writes, and any other file --
    /// with the same row in each. Oracle: CONTRIBUTING §8 -- a reference is
    /// what a person writes; the table holds none.
    #[test]
    fn the_measured_times_keys_name_no_decision() {
        let mut tree = Tree::new();
        tree.insert(
            "docs/decisions/0001-first.md",
            "# 0001\n\n**Status:** accepted\n",
        );
        let row = "programs\tatomos-x target decisions 2916bbc55d7d\t0.0\n";
        tree.insert(super::MEASURED, row);
        tree.insert("ci/other-times.tsv", row);
        let mut findings = Vec::new();
        let records = decisions::read(&tree, &mut findings);
        check(&tree, &records, &mut findings);
        let said: Vec<String> = findings
            .iter()
            .filter(|finding| finding.line > 0)
            .map(|finding| format!("{}:{}", finding.path, finding.line))
            .collect();
        assert_eq!(said, ["ci/other-times.tsv:1"]);
    }

    /// Technique: partition of what stands between two words. Oracle: the
    /// rulebook's §8 -- white space and a comment's leaders, one white space
    /// at least.
    #[test]
    fn a_gap_is_white_space_and_a_comment_s_leaders() {
        assert_eq!(gap(" 0125"), Some(1));
        assert_eq!(gap("\n//! 0225"), Some(5));
        assert_eq!(gap("\n   * > # 1"), Some(10));
        assert_eq!(gap("//0125"), None);
        assert_eq!(gap("0125"), None);
        assert_eq!(gap(""), None);
    }

    /// Technique: boundary of a number's width, a date's year beside it.
    /// Oracle: a decision is four digits; a rule one to three.
    #[test]
    fn a_number_is_its_width_and_no_date() {
        assert_eq!(number("0125's", Some(4)), Some("0125"));
        assert_eq!(number("2026-12-20", Some(4)), None);
        assert_eq!(number("01250", Some(4)), None);
        assert_eq!(number("125", Some(4)), None);
        assert_eq!(number("39)", None), Some("39"));
        assert_eq!(number("1000", None), None);
        assert_eq!(number("x", None), None);
    }

    /// Technique: each separator of a list, and what ends one. Oracle:
    /// English lists -- commas, `and`, `or`, `to`, an Oxford comma.
    #[test]
    fn a_list_goes_on_by_commas_and_its_words() {
        let found =
            |text| -> Vec<&str> { more(text, Some(4)).into_iter().map(|(_, n)| n).collect() };
        assert_eq!(
            found(", 0002, and 0003 or 0004 to 0005."),
            ["0002", "0003", "0004", "0005"]
        );
        assert_eq!(found(" and\n/// 0002"), ["0002"]);
        assert_eq!(found(", 2026-12-20"), Vec::<&str>::new());
        assert_eq!(found(", 2026 saw"), Vec::<&str>::new());
        assert_eq!(found(", 0002\n//! and 0003"), ["0002", "0003"]);
        assert_eq!(found(", 0002 (x)"), ["0002"]);
        assert_eq!(found(", 0002 order"), Vec::<&str>::new());
        assert_eq!(found(" with 0002"), Vec::<&str>::new());
        assert_eq!(found(" android 0002"), Vec::<&str>::new());
        assert_eq!(found("."), Vec::<&str>::new());
        assert_eq!(found(","), Vec::<&str>::new());
        assert_eq!(
            more(", 4 and 20", None)
                .into_iter()
                .map(|(_, n)| n)
                .collect::<Vec<_>>(),
            ["4", "20"]
        );
    }

    /// Technique: partition of what names a decision -- each form, its
    /// near misses. Oracle: the forms CONTRIBUTING §8 names.
    #[test]
    fn a_decision_is_named_by_its_word_and_number() {
        let found =
            |text| -> Vec<&str> { named_decisions(text).into_iter().map(|(_, n)| n).collect() };
        assert_eq!(
            found(
                "Decision 0001; decisions 0120 and 0131; [decision\n//! 0225](x); the decision 0059's"
            ),
            ["0001", "0120", "0131", "0225", "0059"]
        );
        for near in [
            "indecision 0001",
            "a_decision 0001",
            "decision 2026-12-20",
            "decision A-2",
            "decisions0001",
            "decision",
            "ecision 0001",
            "measurement 0136",
        ] {
            assert_eq!(found(near), Vec::<&str>::new(), "{near}");
        }
        assert_eq!(named_decisions("a decision 0215.")[0].0, 11);
    }

    /// Technique: partition of links -- outside and inside the records'
    /// directory, a measurement's, a link with no page. Oracle: the
    /// forms CONTRIBUTING §8 names.
    #[test]
    fn a_record_is_linked_by_its_file() {
        let text = "[a](docs/decisions/0125-atomos-syscall.md#x), [b](0011-rustix.md), \
                    ../measurements/0136-k.md, decisions/0125-no-page, decisions/012-a.md, \
                    decisions/0125a.md";
        let found = |path| -> Vec<&str> {
            linked_files(text, path)
                .into_iter()
                .map(|(_, f)| f)
                .collect()
        };
        assert_eq!(found("README.md"), ["0125-atomos-syscall.md"]);
        assert_eq!(
            found("docs/decisions/0001-a.md"),
            ["0125-atomos-syscall.md", "0011-rustix.md"]
        );
    }

    /// Technique: partition of what names a numbered rule -- each form,
    /// another document's section. Oracle: the forms CONTRIBUTING §8 names.
    #[test]
    fn a_rule_is_named_by_its_paragraph_and_number() {
        let found = |text| -> Vec<(String, &str)> {
            named_rules(text)
                .into_iter()
                .map(|(_, id, n)| (id, n))
                .collect()
        };
        assert_eq!(
            found(
                "§5d rule 39; §5d's rules 9 and 20; [§5d](../CONTRIBUTING.md#5d-x) rule 47; \
                 §15.17; §15.3)"
            ),
            [
                ("§5d".to_owned(), "39"),
                ("§5d".to_owned(), "9"),
                ("§5d".to_owned(), "20"),
                ("§5d".to_owned(), "47"),
                ("§15".to_owned(), "17"),
                ("§15".to_owned(), "3"),
            ]
        );
        for near in [
            "RFC 9110 §15.5.21",
            "research §15, rules 1 to 59",
            "§15.1000",
            "§15",
            "§5d",
            "§x rule 1",
            "§5d ruler 1",
            "§5d rule x",
            "§5d rule",
            "[§5d](x rule 1",
        ] {
            assert_eq!(found(near), Vec::<(String, &str)>::new(), "{near}");
        }
        assert_eq!(found("§15 rule 2"), [("§15".to_owned(), "2")]);
        // `§` is two bytes of UTF-8.
        assert_eq!(named_rules("x §15.4")[0].0, 7);
    }
}
