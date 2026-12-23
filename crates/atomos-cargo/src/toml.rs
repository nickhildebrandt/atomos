// SPDX-License-Identifier: Apache-2.0

//! The part of TOML that Cargo's files are written in, read into
//! statements -- a table's header, or a key and its value -- for
//! [`crate::manifest`] and [`crate::lock`], and as a value's strings for
//! [`crate::configuration`] and the image programs' build, which read
//! their files line by line ([`plain_string`], [`plain_strings`]): the
//! workspace's one reading of the TOML of Cargo's files.
//!
//! It is a reading of what those files say, not a TOML parser: it knows
//! strings of all four kinds, comments, keys bare, quoted and dotted, and
//! values that span lines inside their brackets, and it hands a value over
//! as its tokens for the reader that asked to take apart. Whatever it
//! cannot place is an [`Error`] naming the line, never a guess: a value
//! read past would leave a crate out of an epoch (decision 0159). An
//! escape it does not read as cargo reads it -- `\u`, `\b`, any but `\n`,
//! `\t`, `\"`, `\\` and a line-ending backslash -- is such a line too:
//! read past, a string would say one thing here and another to cargo.

/// A line of a Cargo file this reading cannot be sure of.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}, {text:?}, is {form}, which the reading of what a crate links does not know")]
pub struct Error {
    /// Which, counting from one.
    pub line: usize,
    /// What it says.
    pub text: String,
    /// What it is.
    pub form: &'static str,
}

/// One token of a line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Token {
    /// A bare key, or a value written without quotes: `name`, `4`, `true`.
    Word(String),
    /// A string of any of the four kinds, its escapes read.
    Text(String),
    /// Any other character: brackets, braces, `=`, `.`, `,`.
    Mark(char),
    /// The end of a line.
    End,
}

/// A statement of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Statement {
    /// `[a.b]`, or `[[a.b]]` for an array of tables.
    Header {
        /// The names, dotted apart.
        names: Vec<String>,
        /// Whether it is `[[...]]`.
        array: bool,
        /// Where.
        line: usize,
    },
    /// `key = value`.
    Pair {
        /// The key's names, dotted apart.
        key: Vec<String>,
        /// The value's tokens, the ends of lines inside it left out.
        value: Vec<Token>,
        /// Where it starts.
        line: usize,
    },
}

/// The statements of `text`, in order.
pub(crate) fn statements(text: &str) -> Result<Vec<Statement>, Error> {
    let tokens = tokens(text)?;
    let refused = |line: usize, form| Error {
        line,
        text: text.lines().nth(line - 1).unwrap_or_default().to_owned(),
        form,
    };
    let mut statements = Vec::new();
    let mut at = 0;
    while let Some((token, line)) = tokens.get(at) {
        let line = *line;
        match token {
            Token::End => at += 1,
            Token::Mark('[') => {
                let array = matches!(tokens.get(at + 1), Some((Token::Mark('['), _)));
                at += 1 + usize::from(array);
                let (names, next) =
                    names(&tokens, at).ok_or_else(|| refused(line, "a header without a name"))?;
                at = next;
                for _ in 0..=usize::from(array) {
                    if !matches!(tokens.get(at), Some((Token::Mark(']'), _))) {
                        return Err(refused(line, "a header not closed"));
                    }
                    at += 1;
                }
                if !matches!(tokens.get(at), None | Some((Token::End, _))) {
                    return Err(refused(line, "a header with more after it"));
                }
                statements.push(Statement::Header { names, array, line });
            }
            _ => {
                let (key, next) = names(&tokens, at)
                    .ok_or_else(|| refused(line, "neither a header nor a key"))?;
                if !matches!(tokens.get(next), Some((Token::Mark('='), _))) {
                    return Err(refused(line, "a key without a value"));
                }
                at = next + 1;
                let mut value = Vec::new();
                let mut depth = 0_usize;
                while let Some((token, _)) = tokens.get(at) {
                    match token {
                        Token::End if depth == 0 => break,
                        Token::End => {}
                        Token::Mark('[' | '{') => {
                            depth += 1;
                            value.push(token.clone());
                        }
                        Token::Mark(']' | '}') => {
                            depth = depth.checked_sub(1).ok_or_else(|| {
                                refused(line, "a bracket closed that was never opened")
                            })?;
                            value.push(token.clone());
                        }
                        _ => value.push(token.clone()),
                    }
                    at += 1;
                }
                if depth > 0 {
                    return Err(refused(line, "a value not closed by the end of the file"));
                }
                if value.is_empty() {
                    return Err(refused(line, "a key without a value"));
                }
                statements.push(Statement::Pair { key, value, line });
            }
        }
    }
    Ok(statements)
}

/// The names of a key or a header from `at`, dotted apart, and where they
/// end.
fn names(tokens: &[(Token, usize)], mut at: usize) -> Option<(Vec<String>, usize)> {
    let mut names = Vec::new();
    loop {
        match tokens.get(at) {
            Some((Token::Word(name) | Token::Text(name), _)) => names.push(name.clone()),
            _ => return None,
        }
        at += 1;
        if !matches!(tokens.get(at), Some((Token::Mark('.'), _))) {
            return Some((names, at));
        }
        at += 1;
    }
}

/// A value that is one string.
pub(crate) fn string(value: &[Token]) -> Option<&str> {
    match value {
        [Token::Text(text)] => Some(text),
        _ => None,
    }
}

/// A value that is an array of strings: `["a", "b",]`.
pub(crate) fn strings(value: &[Token]) -> Option<Vec<&str>> {
    let [Token::Mark('['), inner @ .., Token::Mark(']')] = value else {
        return None;
    };
    let mut texts = Vec::new();
    if inner.is_empty() {
        return Some(texts);
    }
    let items: Vec<&[Token]> = inner.split(|token| *token == Token::Mark(',')).collect();
    let last = items.len() - 1;
    for (index, item) in items.into_iter().enumerate() {
        match item {
            // The trailing comma alone: `["a",]`, not `[,]` or `["a",,]`.
            [] if index == last && index > 0 => {}
            [Token::Text(text)] => texts.push(text.as_str()),
            _ => return None,
        }
    }
    Some(texts)
}

/// A value that is an inline table: `{ key = value, ... }`, as its keys
/// and values, the keys' names dotted apart.
pub(crate) fn inline(value: &[Token]) -> Option<Vec<(Vec<&str>, &[Token])>> {
    let [Token::Mark('{'), inner @ .., Token::Mark('}')] = value else {
        return None;
    };
    let mut pairs = Vec::new();
    if inner.is_empty() {
        return Some(pairs);
    }
    let mut depth = 0_usize;
    let mut start = 0;
    let mut items = Vec::new();
    for (at, token) in inner.iter().enumerate() {
        match token {
            Token::Mark('[' | '{') => depth += 1,
            Token::Mark(']' | '}') => depth = depth.checked_sub(1)?,
            Token::Mark(',') if depth == 0 => {
                items.push(&inner[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    items.push(&inner[start..]);
    let last = items.len() - 1;
    for (index, item) in items.into_iter().enumerate() {
        if item.is_empty() && index == last && index > 0 {
            continue;
        }
        let equals = item.iter().position(|token| *token == Token::Mark('='))?;
        let (key, rest) = item.split_at(equals);
        let mut names = Vec::new();
        for (index, token) in key.iter().enumerate() {
            match (index % 2, token) {
                (0, Token::Word(name) | Token::Text(name)) => names.push(name.as_str()),
                (1, Token::Mark('.')) => {}
                _ => return None,
            }
        }
        if names.is_empty() || key.len() % 2 == 0 || rest.len() < 2 {
            return None;
        }
        pairs.push((names, &rest[1..]));
    }
    Some(pairs)
}

/// The string `value` is -- a value on one line, as a line-by-line reader
/// takes it after its key, in the one spelling cargo writes such a value
/// in: one basic string, `"..."`, with no escape and nothing after it -- or
/// none for anything else. Without an escape, the string is what the file
/// spells between its quotes, which this hands back.
#[must_use]
pub fn plain_string(value: &str) -> Option<&str> {
    if value.contains(['\\', '\n']) {
        return None;
    }
    let inner = value.strip_prefix('"')?.strip_suffix('"')?;
    let tokens = tokens(value).ok()?;
    match tokens.as_slice() {
        [(Token::Text(text), _)] if text == inner => Some(inner),
        _ => None,
    }
}

/// The strings `value` is -- a value on one line, in the one spelling cargo
/// writes such a value in: an array of basic strings, each without an
/// escape, nothing after it, `["a", "b"]` -- or none for anything else.
#[must_use]
pub fn plain_strings(value: &str) -> Option<Vec<String>> {
    if value.contains(['\\', '\n', '\'']) || !value.starts_with('[') || !value.ends_with(']') {
        return None;
    }
    let tokens: Vec<Token> = tokens(value)
        .ok()?
        .into_iter()
        .map(|(token, _)| token)
        .collect();
    let texts = strings(&tokens)?;
    // With no literal string in it, each string is a basic one, between two
    // of the value's double quotes.
    (value.matches('"').count() == 2 * texts.len())
        .then(|| texts.into_iter().map(str::to_owned).collect())
}

/// The tokens of `text`, each with its line, counting from one.
fn tokens(text: &str) -> Result<Vec<(Token, usize)>, Error> {
    let lines: Vec<&str> = text.lines().collect();
    let refused = |line: usize, form| Error {
        line,
        text: lines.get(line - 1).copied().unwrap_or_default().to_owned(),
        form,
    };
    let mut tokens = Vec::new();
    let mut line = 1;
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        match character {
            '\n' => {
                tokens.push((Token::End, line));
                line += 1;
            }
            ' ' | '\t' | '\r' => {}
            '#' => while characters.next_if(|&next| next != '\n').is_some() {},
            '"' | '\'' => {
                let started = line;
                let long = characters.next_if_eq(&character).is_some();
                let read = if long && characters.next_if_eq(&character).is_none() {
                    // `""` or `''`: the empty string.
                    String::new()
                } else {
                    // A line break right after the opening quotes is not
                    // part of a long string.
                    if long && characters.next_if_eq(&'\n').is_some() {
                        line += 1;
                    }
                    let basic = character == '"';
                    let mut read = String::new();
                    let mut closed = false;
                    while let Some(next) = characters.next() {
                        if next == character {
                            if !long {
                                closed = true;
                                break;
                            }
                            if characters.next_if_eq(&character).is_some() {
                                if characters.next_if_eq(&character).is_some() {
                                    closed = true;
                                    break;
                                }
                                read.push(character);
                            }
                            read.push(character);
                        } else if next == '\n' {
                            if !long {
                                break;
                            }
                            line += 1;
                            read.push(next);
                        } else if next == '\\' && basic {
                            match characters.next() {
                                Some('n') => read.push('\n'),
                                Some('t') => read.push('\t'),
                                Some('\n') if long => {
                                    // A line-ending backslash: the break
                                    // and the white space after it go.
                                    line += 1;
                                    while let Some(blank) =
                                        characters.next_if(|blank| blank.is_whitespace())
                                    {
                                        if blank == '\n' {
                                            line += 1;
                                        }
                                    }
                                }
                                Some(escaped @ ('"' | '\\')) => read.push(escaped),
                                Some(_) => {
                                    return Err(refused(
                                        line,
                                        "a string with an escape this reading does not read",
                                    ));
                                }
                                None => break,
                            }
                        } else {
                            read.push(next);
                        }
                    }
                    if !closed {
                        return Err(refused(started, "a string never closed"));
                    }
                    read
                };
                tokens.push((Token::Text(read), started));
            }
            word if is_word(word) => {
                let mut read = String::from(word);
                while let Some(next) = characters.next_if(|&next| is_word(next)) {
                    read.push(next);
                }
                tokens.push((Token::Word(read), line));
            }
            mark => tokens.push((Token::Mark(mark), line)),
        }
    }
    Ok(tokens)
}

/// A character of a bare key or of a value written without quotes.
fn is_word(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '+')
}

#[cfg(test)]
mod tests {
    use super::{Error, Statement, Token, inline, statements, string, strings};

    fn quoted(text: &str) -> Token {
        Token::Text(text.to_owned())
    }

    #[test]
    fn every_kind_of_string_and_key_is_read_as_cargo_writes_them() {
        let read = statements(
            "# a comment \"with a quote\n\
             [package] # and one after\n\
             name = \"a # not a comment\"\n\
             \"quoted key\".dotted = 'literal \\n kept'\n\
             long = \"\"\"\n  first \\\n   second \"\" \\\" \"\"\"\n\
             raw = '''it's\nthere'''\n\
             empty = \"\"\n\
             [[bin]]\n\
             list = [\n  \"x\", # one\n  \"y\",\n]\n",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let header = |names: &[&str], array, line| Statement::Header {
            names: names.iter().map(|&name| name.to_owned()).collect(),
            array,
            line,
        };
        let pair = |key: &[&str], value: Vec<Token>, line| Statement::Pair {
            key: key.iter().map(|&name| name.to_owned()).collect(),
            value,
            line,
        };
        assert_eq!(
            read,
            [
                header(&["package"], false, 2),
                pair(&["name"], vec![quoted("a # not a comment")], 3),
                pair(
                    &["quoted key", "dotted"],
                    vec![quoted("literal \\n kept")],
                    4
                ),
                pair(&["long"], vec![quoted("  first second \"\" \" ")], 5),
                pair(&["raw"], vec![quoted("it's\nthere")], 8),
                pair(&["empty"], vec![quoted("")], 10),
                header(&["bin"], true, 11),
                pair(
                    &["list"],
                    vec![
                        Token::Mark('['),
                        quoted("x"),
                        Token::Mark(','),
                        quoted("y"),
                        Token::Mark(','),
                        Token::Mark(']')
                    ],
                    12
                ),
            ]
        );
    }

    /// Technique: equivalence partitioning of a value on one line -- a
    /// basic string, a literal one, one with a comment after it, with an
    /// escape, of a long kind, with more after it, an array of them, with a
    /// trailing comma, and any other shape. Oracle: TOML as cargo reads and
    /// writes it -- the string handed back where it is one basic string
    /// without an escape, spelt as cargo writes it, and none otherwise.
    #[test]
    fn a_plain_value_is_read_as_its_one_string_or_strings_and_nothing_else() {
        for (value, read) in [
            ("\"run --quiet\"", Some("run --quiet")),
            ("\"it's\"", Some("it's")),
            ("'x'", None),
            ("\"x\" # a comment", None),
            ("\"\"", Some("")),
            ("\"a\\\"b\"", None),
            ("\"\"\"x\"\"\"", None),
            ("'''x'''", None),
            ("\"x\" \"y\"", None),
            ("\"x\"y", None),
            ("\"x", None),
            ("x", None),
            ("[\"x\"]", None),
            ("", None),
        ] {
            assert_eq!(super::plain_string(value), read, "{value}");
        }
        for (value, read) in [
            (
                "[\"-C\", \"target-cpu=x\"]",
                Some(vec!["-C", "target-cpu=x"]),
            ),
            ("[\"-C\", 'target-cpu=x']", None),
            ("[\"a\"] # a comment", None),
            ("[\"a\",]", Some(vec!["a"])),
            ("[]", Some(vec![])),
            ("[\"a\\\"\"]", None),
            ("[\"a\" \"b\"]", None),
            ("[\"a]", None),
            ("[a]", None),
            ("\"a\"", None),
        ] {
            let read: Option<Vec<String>> =
                read.map(|texts| texts.into_iter().map(str::to_owned).collect());
            assert_eq!(super::plain_strings(value), read, "{value}");
        }
    }

    #[test]
    fn a_value_is_taken_apart_only_in_the_shape_asked_for() {
        let value = |text: &str| -> Vec<Token> {
            match statements(&format!("key = {text}\n")).as_deref() {
                Ok([Statement::Pair { value, .. }]) => value.clone(),
                other => panic!("one pair: {other:?}"),
            }
        };
        assert_eq!(string(&value("\"x\"")), Some("x"));
        assert_eq!(string(&value("4")), None);
        assert_eq!(string(&value("\"a\\nb\\tc\"")), Some("a\nb\tc"));
        // Any other escape is refused by its line: kept as written, the
        // string would say `\u0041` where cargo reads `A`.
        for escaped in ["\"\\u0041\"", "\"\\e\"", "\"\\r\"", "\"\"\"\\b\"\"\""] {
            let refused = statements(&format!("[package]\nkey = {escaped}\n")).expect_err(escaped);
            assert_eq!(
                (refused.line, refused.form),
                (2, "a string with an escape this reading does not read"),
                "{escaped}"
            );
        }
        assert_eq!(
            string(&value("'\\u0041'")),
            Some("\\u0041"),
            "a literal string has no escapes"
        );
        assert_eq!(
            string(&value("\"\"\"x \\\n\n   y\"\"\"")),
            Some("x y"),
            "a line-ending backslash takes the empty lines after it too"
        );
        assert_eq!(strings(&value("[\"a\", \"b\"]")), Some(vec!["a", "b"]));
        assert_eq!(strings(&value("[\"a\",]")), Some(vec!["a"]));
        assert_eq!(strings(&value("[]")), Some(vec![]));
        assert_eq!(strings(&value("[\"a\",,]")), None);
        assert_eq!(strings(&value("[\"a\" \"b\"]")), None);
        assert_eq!(strings(&value("[1]")), None);
        assert_eq!(strings(&value("[,]")), None);
        assert_eq!(strings(&value("[, \"a\"]")), None);
        assert_eq!(strings(&value("\"a\"")), None);
        let table = value("{ path = \"crates/a\", features = [\"x\", \"y\"], a.b = true, }");
        let pairs = inline(&table).unwrap_or_else(|| panic!("an inline table"));
        let keys: Vec<Vec<&str>> = pairs.iter().map(|(key, _)| key.clone()).collect();
        assert_eq!(keys, [vec!["path"], vec!["features"], vec!["a", "b"]]);
        assert_eq!(string(pairs[0].1), Some("crates/a"));
        assert_eq!(inline(&value("{}")), Some(vec![]));
        for shape in [
            "{ = 1 }",
            "{ a }",
            "{ a = }",
            "{ a b = 1 }",
            "{ a. = 1 }",
            "{ , }",
            "\"x\"",
        ] {
            assert_eq!(inline(&value(shape)), None, "{shape}");
        }
    }

    #[test]
    fn a_line_that_could_be_read_two_ways_is_refused_with_its_place() {
        for (text, line, form) in [
            ("a = \"open\nb = 1\n", 1, "a string never closed"),
            ("a = \"\"\"open\n", 1, "a string never closed"),
            ("\n[]\n", 2, "a header without a name"),
            ("[a\n", 1, "a header not closed"),
            ("[[a]\n", 1, "a header not closed"),
            ("[a] b\n", 1, "a header with more after it"),
            ("= 1\n", 1, "neither a header nor a key"),
            ("a\n", 1, "a key without a value"),
            ("a =\n", 1, "a key without a value"),
            ("a = [1\n", 1, "a value not closed by the end of the file"),
            ("a = 1]\n", 1, "a bracket closed that was never opened"),
        ] {
            assert_eq!(
                statements(text),
                Err(Error {
                    line,
                    text: text.lines().nth(line - 1).unwrap_or_default().to_owned(),
                    form,
                }),
                "{text:?}"
            );
        }
        let error = statements("a = 'x\n").expect_err("refused");
        assert_eq!(
            error.to_string(),
            "line 1, \"a = 'x\", is a string never closed, which the reading of what a crate links \
             does not know"
        );
        assert_eq!(
            statements("a = \"\\").map_err(|error| error.form),
            Err("a string never closed")
        );
    }
}
