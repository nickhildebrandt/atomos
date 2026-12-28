// SPDX-License-Identifier: Apache-2.0

//! The scanner: a rules file cut into rules, and a rule into its header's
//! words and its options, each with the byte of the file it begins at.
//! Nothing is interpreted here but the rule language's own structure --
//! comments, lines continued by a backslash, the parentheses, the
//! semicolons between options and the backslash that escapes one
//! (Suricata 8, "Rules Format": `;` and `"` are escaped in a value, and so
//! the backslash itself).

use crate::refusal::{Reason, Refused, Subject};

/// One rule's text, joined from its lines, with the byte of the file each
/// of its parts came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Text {
    /// The rule, its continued lines joined without their backslashes.
    pub(crate) text: String,
    /// Where each line's part begins in `text`, with the byte of the file
    /// it begins at: ascending, the first at nought.
    pieces: Vec<(usize, usize)>,
}

impl Text {
    /// The byte of the file at `offset` of the joined text.
    pub(crate) fn at(&self, offset: usize) -> usize {
        let index = self
            .pieces
            .partition_point(|(start, _)| *start <= offset)
            .saturating_sub(1);
        let (start, file) = self.pieces[index];
        file + (offset - start)
    }

    /// The byte of the file the rule begins at.
    pub(crate) fn start(&self) -> usize {
        self.at(0)
    }
}

/// The rules of a file: every line that is neither blank nor a comment
/// (`#` first, a rule left out as well), a line ending in a backslash
/// joined with the next. A continued rule that ends the file is still a
/// rule, refused by what it lacks.
pub(crate) fn rules(file: &str) -> Vec<Text> {
    let mut out = Vec::new();
    let mut open: Option<Text> = None;
    let mut offset = 0;
    for whole in file.split_inclusive('\n') {
        let line_start = offset;
        offset += whole.len();
        let line = whole.trim_end_matches(['\n', '\r']);
        let skipped = if open.is_some() {
            0
        } else {
            let trimmed = line.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            line.len() - trimmed.len()
        };
        let body = line[skipped..].trim_end();
        let (body, continued) = match body.strip_suffix('\\') {
            Some(before) => (before, true),
            None => (body, false),
        };
        let rule = open.get_or_insert_with(|| Text {
            text: String::new(),
            pieces: Vec::new(),
        });
        rule.pieces.push((rule.text.len(), line_start + skipped));
        rule.text.push_str(body);
        if !continued {
            out.extend(open.take());
        }
    }
    out.extend(open);
    out
}

/// A rule cut into its header's words and its options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Cut<'a> {
    /// The header's words: action, protocol, source, source ports,
    /// direction, destination, destination ports -- a bracketed group
    /// one word, whatever spaces it holds.
    pub(crate) header: Vec<Word<'a>>,
    /// The options in their order.
    pub(crate) options: Vec<Item<'a>>,
}

/// A word of the header, or an option's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Word<'a> {
    /// The text.
    pub(crate) text: &'a str,
    /// The byte of the file it begins at.
    pub(crate) at: usize,
}

/// An option: its name, and its value where a colon gives one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Item<'a> {
    /// The name as written, spaces trimmed.
    pub(crate) name: &'a str,
    /// The byte of the file the name begins at.
    pub(crate) at: usize,
    /// The value after the colon, spaces trimmed, its escapes as written.
    pub(crate) value: Option<Word<'a>>,
}

impl Item<'_> {
    /// A refusal of this option.
    pub(crate) fn refused(&self, reason: Reason) -> Refused {
        Refused {
            at: self.at,
            subject: Subject::Keyword(self.name.to_ascii_lowercase()),
            reason,
        }
    }
}

/// The refusal of the rule's text at `at`.
fn text_refused(at: usize, why: &str) -> Refused {
    Refused {
        at,
        subject: Subject::Text,
        reason: Reason::Malformed(why.to_owned()),
    }
}

/// `rule` cut: the header before the first `(`, the options between it
/// and the `)` that ends the rule, cut at every `;` no backslash escapes.
pub(crate) fn cut(rule: &Text) -> Result<Cut<'_>, Refused> {
    let text = rule.text.as_str();
    let open = text.find('(').ok_or_else(|| {
        text_refused(
            rule.start(),
            "no options: a rule's options are in parentheses",
        )
    })?;
    let ended = text.trim_end();
    if !ended.ends_with(')') || ended.len() - 1 <= open {
        return Err(text_refused(
            rule.at(ended.len() - 1),
            "a rule ends with the ) that closes its options",
        ));
    }
    let header = words(rule, &text[..open])?;
    let options = items(rule, open + 1, &text[open + 1..ended.len() - 1])?;
    Ok(Cut { header, options })
}

/// The header's words: split at spaces outside brackets.
fn words<'a>(rule: &Text, header: &'a str) -> Result<Vec<Word<'a>>, Refused> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = None;
    for (offset, character) in header.char_indices() {
        match character {
            '[' => depth += 1,
            ']' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| text_refused(rule.at(offset), "a ] that closes no ["))?;
            }
            _ => {}
        }
        if character.is_ascii_whitespace() && depth == 0 {
            if let Some(begin) = start.take() {
                out.push(Word {
                    text: &header[begin..offset],
                    at: rule.at(begin),
                });
            }
        } else if start.is_none() {
            start = Some(offset);
        }
    }
    if depth != 0 {
        return Err(text_refused(rule.start(), "a [ that no ] closes"));
    }
    if let Some(begin) = start {
        out.push(Word {
            text: &header[begin..],
            at: rule.at(begin),
        });
    }
    Ok(out)
}

/// The options of `body`, which begins at `base` of the rule's text.
fn items<'a>(rule: &Text, base: usize, body: &'a str) -> Result<Vec<Item<'a>>, Refused> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (offset, byte) in body.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' => escaped = true,
            b';' => {
                out.push(item(rule, base + start, &body[start..offset])?);
                start = offset + 1;
            }
            _ => {}
        }
    }
    let rest = &body[start..];
    if !rest.trim().is_empty() {
        let leading = rest.len() - rest.trim_start().len();
        return Err(text_refused(
            rule.at(base + start + leading),
            "an option is ended by ;",
        ));
    }
    Ok(out)
}

/// The option of `piece`, which begins at `base` of the rule's text.
fn item<'a>(rule: &Text, base: usize, piece: &'a str) -> Result<Item<'a>, Refused> {
    let leading = piece.len() - piece.trim_start().len();
    let (name, value) = match piece.find(':') {
        Some(colon) => {
            let raw = &piece[colon + 1..];
            let value_leading = raw.len() - raw.trim_start().len();
            (
                &piece[..colon],
                Some(Word {
                    text: raw.trim(),
                    at: rule.at(base + colon + 1 + value_leading),
                }),
            )
        }
        None => (piece, None),
    };
    let name = name.trim();
    if name.is_empty() {
        return Err(text_refused(
            rule.at(base + leading),
            "an option has a name: an empty one between two ;, or a colon first",
        ));
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err(text_refused(
            rule.at(base + leading),
            "an option's name is letters, digits and . _ -",
        ));
    }
    Ok(Item {
        name,
        at: rule.at(base + leading),
        value,
    })
}

#[cfg(test)]
mod tests {
    use super::{cut, rules};
    use crate::refusal::{Reason, Subject};

    /// Verifies: REQ-IDS-1. Technique: syntax. Oracle: specification.
    /// Comments and blank lines are no rules, a backslash continues a
    /// rule on the next line, and each part keeps the byte of the file
    /// it came from (Suricata 8, "Rules Format").
    #[test]
    fn a_file_is_cut_into_rules_with_their_places() {
        let file = "# a comment\r\n\n  #alert left out\n  alert ip any any -> any any (sid:1;)\nalert tcp any any \\\n  -> any any (sid:2;)\nalert ip any any -> any any \\";
        let found = rules(file);
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].text, "alert ip any any -> any any (sid:1;)");
        assert_eq!(
            found[0].start(),
            file.find("alert ip").expect("the first rule")
        );
        assert_eq!(found[1].text, "alert tcp any any   -> any any (sid:2;)");
        let second = file.find("alert tcp").expect("the second rule");
        assert_eq!(found[1].at(10), second + 10);
        assert_eq!(found[1].at(18), second + 20);
        assert_eq!(found[2].text, "alert ip any any -> any any ");
    }

    /// Verifies: REQ-IDS-1. Technique: syntax. Oracle: specification.
    /// The header is cut at spaces outside brackets and the options at
    /// every semicolon no backslash escapes (Suricata 8, "Rules Format").
    #[test]
    fn a_rule_is_cut_into_its_header_and_its_options() {
        let file = r#"alert tcp [1.1.1.1, 2.2.2.2] [80, 81] -> any any (msg:"a\;b\\"; nocase ; content:"x";)"#;
        let found = rules(file);
        let rule = cut(&found[0]).expect("a rule");
        let header: Vec<&str> = rule.header.iter().map(|word| word.text).collect();
        assert_eq!(
            header,
            [
                "alert",
                "tcp",
                "[1.1.1.1, 2.2.2.2]",
                "[80, 81]",
                "->",
                "any",
                "any"
            ]
        );
        assert_eq!(rule.header[3].at, file.find("[80").expect("the ports"));
        assert_eq!(rule.options.len(), 3);
        assert_eq!(rule.options[0].name, "msg");
        assert_eq!(
            rule.options[0].value.map(|value| value.text),
            Some(r#""a\;b\\""#)
        );
        assert_eq!(rule.options[1].name, "nocase");
        assert_eq!(rule.options[1].value, None);
        assert_eq!(rule.options[1].at, file.find("nocase").expect("nocase"));
        assert_eq!(
            rule.options[2].value.map(|value| value.at),
            file.find(r#""x""#)
        );
    }

    /// Verifies: REQ-IDS-1. Technique: syntax. Oracle: specification.
    /// A rule without its parentheses, with an unbalanced bracket, an
    /// empty option, an option not ended by `;` or a name of other
    /// characters is refused as text, at the byte that breaks it.
    #[test]
    fn a_rule_whose_structure_is_broken_is_refused_as_text() {
        for (text, at) in [
            ("alert ip any any -> any any", 0),
            ("alert ip any any -> any any (sid:1;", 34),
            ("alert ip [any any -> any any (sid:1;)", 0),
            ("alert ip any] any -> any any (sid:1;)", 12),
            ("alert ip any any -> any any (sid:1;;)", 35),
            ("alert ip any any -> any any (sid:1; nocase)", 36),
            ("alert ip any any -> any any (s d:1;)", 29),
            ("alert ip any any -> any any (:1;)", 29),
            ("alert ip any any -> any any )(", 29),
        ] {
            let found = rules(text);
            let refused = cut(&found[0]).expect_err(text);
            assert_eq!(refused.subject, Subject::Text, "{text}");
            assert!(matches!(refused.reason, Reason::Malformed(_)), "{text}");
            assert_eq!(refused.at, at, "{text}");
        }
    }
}
