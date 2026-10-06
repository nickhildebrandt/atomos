// SPDX-License-Identifier: Apache-2.0

//! Just enough JSON to read what `nft -j` answers.
//!
//! The daemon depends on nothing (§5), so this is its own rather than a
//! library's: values, arrays, objects, strings with their escapes, numbers --
//! and a bound on how deep it goes, because what it reads comes from a program
//! on a machine under test, and a parser that recursed as deep as its input
//! asked would be a parser that input could crash.

/// One value.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Json {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number. nftables answers with whole numbers -- handles, ports,
    /// rates -- and every one of those is exact in a double.
    Number(f64),
    /// A string, with its escapes taken out.
    String(String),
    /// An array.
    Array(Vec<Json>),
    /// An object, in the order it was written.
    Object(Vec<(String, Json)>),
}

impl Json {
    /// The value of an object's key.
    pub(crate) fn get(&self, key: &str) -> Option<&Json> {
        let Self::Object(fields) = self else {
            return None;
        };
        fields
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    /// A string's text.
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(text) => Some(text),
            _ => None,
        }
    }

    /// An array's values.
    pub(crate) fn as_array(&self) -> Option<&[Json]> {
        match self {
            Self::Array(values) => Some(values),
            _ => None,
        }
    }

    /// A number that is a port: whole, and in a port's range.
    pub(crate) fn as_port(&self) -> Option<u16> {
        let Self::Number(number) = self else {
            return None;
        };
        // A whole number in range converts exactly; anything else is not a
        // port, and the check says so rather than rounding.
        (number.fract() == 0.0 && (0.0..=f64::from(u16::MAX)).contains(number))
            .then(|| format!("{number}").parse().ok())
            .flatten()
    }
}

/// How deep a value may nest. nftables' answer nests about eight deep; this is
/// far past it and far short of a stack.
const DEEPEST: usize = 64;

/// Read one value, and nothing after it.
///
/// # Errors
///
/// What is wrong, and at which byte.
pub(crate) fn parse(text: &str) -> Result<Json, String> {
    let mut reader = Reader {
        bytes: text.as_bytes(),
        at: 0,
    };
    reader.blank();
    let value = reader.value(0)?;
    reader.blank();
    if reader.at == reader.bytes.len() {
        Ok(value)
    } else {
        Err(format!("something after the value, at byte {}", reader.at))
    }
}

/// Where reading has got to.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    /// Past the whitespace JSON allows between tokens.
    fn blank(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn take(&mut self, wanted: u8) -> Result<(), String> {
        if self.peek() == Some(wanted) {
            self.at += 1;
            Ok(())
        } else {
            Err(format!(
                "{:?} expected at byte {}",
                char::from(wanted),
                self.at
            ))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > DEEPEST {
            return Err(format!(
                "nested deeper than {DEEPEST}, which no answer of nft's is"
            ));
        }
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.string().map(Json::String),
            Some(b't') => self.word("true", Json::Bool(true)),
            Some(b'f') => self.word("false", Json::Bool(false)),
            Some(b'n') => self.word("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(other) => Err(format!(
                "{:?} at byte {}, where a value was expected",
                char::from(other),
                self.at
            )),
            None => Err("the end, where a value was expected".to_owned()),
        }
    }

    fn word(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.at..].starts_with(word.as_bytes()) {
            self.at += word.len();
            Ok(value)
        } else {
            Err(format!("not {word:?} at byte {}", self.at))
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, String> {
        self.at += 1;
        self.blank();
        let mut fields = Vec::new();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(Json::Object(fields));
        }
        loop {
            self.blank();
            let name = self.string()?;
            self.blank();
            self.take(b':')?;
            self.blank();
            fields.push((name, self.value(depth + 1)?));
            self.blank();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(Json::Object(fields));
                }
                _ => return Err(format!("',' or '}}' expected at byte {}", self.at)),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Json, String> {
        self.at += 1;
        self.blank();
        let mut values = Vec::new();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(Json::Array(values));
        }
        loop {
            self.blank();
            values.push(self.value(depth + 1)?);
            self.blank();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(Json::Array(values));
                }
                _ => return Err(format!("',' or ']' expected at byte {}", self.at)),
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.take(b'"')?;
        let mut out = String::new();
        loop {
            // A run of plain characters at once. It ends at a quote, a
            // backslash or a control character, all of them ASCII, so it ends
            // on a character boundary of the text this was given.
            let start = self.at;
            while self
                .peek()
                .is_some_and(|byte| byte != b'"' && byte != b'\\' && byte >= 0x20)
            {
                self.at += 1;
            }
            out.push_str(
                std::str::from_utf8(&self.bytes[start..self.at])
                    .map_err(|_| format!("a string that is not UTF-8 at byte {start}"))?,
            );
            match self.peek() {
                Some(b'"') => {
                    self.at += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.at += 1;
                    self.escape(&mut out)?;
                }
                Some(_) => {
                    return Err(format!(
                        "a control character in a string at byte {}",
                        self.at
                    ));
                }
                None => return Err("a string that does not end".to_owned()),
            }
        }
    }

    fn escape(&mut self, out: &mut String) -> Result<(), String> {
        let escaped = self.peek().ok_or("a string that ends in a backslash")?;
        self.at += 1;
        out.push(match escaped {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let first = self.hex()?;
                // A pair of surrogates is one character; one on its own is
                // none, and is said as the replacement character rather than
                // refused -- nothing nft says hangs on it.
                if (0xD800..0xDC00).contains(&first) && self.bytes[self.at..].starts_with(b"\\u") {
                    self.at += 2;
                    let second = self.hex()?;
                    let joined = 0x10000 + ((first - 0xD800) << 10) + (second.wrapping_sub(0xDC00));
                    if (0xDC00..0xE000).contains(&second) {
                        char::from_u32(joined).unwrap_or(char::REPLACEMENT_CHARACTER)
                    } else {
                        char::REPLACEMENT_CHARACTER
                    }
                } else {
                    char::from_u32(first).unwrap_or(char::REPLACEMENT_CHARACTER)
                }
            }
            other => {
                return Err(format!(
                    "an escape {:?} JSON does not have, at byte {}",
                    char::from(other),
                    self.at - 1
                ));
            }
        });
        Ok(())
    }

    fn hex(&mut self) -> Result<u32, String> {
        let digits = self
            .bytes
            .get(self.at..self.at + 4)
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u32::from_str_radix(digits, 16).ok())
            .ok_or_else(|| format!("four hexadecimal digits expected at byte {}", self.at))?;
        self.at += 4;
        Ok(digits)
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.at;
        while self
            .peek()
            .is_some_and(|byte| matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'))
        {
            self.at += 1;
        }
        std::str::from_utf8(&self.bytes[start..self.at])
            .ok()
            .and_then(|written| written.parse::<f64>().ok())
            .filter(|number| number.is_finite())
            .map(Json::Number)
            .ok_or_else(|| format!("not a number at byte {start}"))
    }
}

#[cfg(test)]
mod tests {
    use super::{Json, parse};

    #[test]
    fn an_answer_of_nfts_is_read_as_it_was_written() {
        let read = parse(
            "{\"nftables\": [{\"rule\": {\"handle\": 6, \"expr\": [{\"match\": {\"op\": \"==\", \
             \"right\": {\"set\": [22, 80]}}}, {\"accept\": null}], \"on\": true, \"off\": false, \
             \"name\": \"a \\\"quoted\\\" \\\\ \\/ \\b\\f\\n\\r\\t \\u00e9 \\ud83d\\ude00 \\ud800x\"}}]}",
        )
        .expect("it is JSON");
        let rule = read
            .get("nftables")
            .and_then(Json::as_array)
            .and_then(|entries| entries[0].get("rule"))
            .expect("a rule");
        assert_eq!(rule.get("handle"), Some(&Json::Number(6.0)));
        assert_eq!(rule.get("on"), Some(&Json::Bool(true)));
        assert_eq!(rule.get("off"), Some(&Json::Bool(false)));
        assert_eq!(
            rule.get("name").and_then(Json::as_str),
            Some("a \"quoted\" \\ / \u{8}\u{c}\n\r\t \u{e9} \u{1f600} \u{fffd}x")
        );
        let expr = rule
            .get("expr")
            .and_then(Json::as_array)
            .expect("its expressions");
        let ports: Vec<Option<u16>> = expr[0]
            .get("match")
            .and_then(|matched| matched.get("right"))
            .and_then(|right| right.get("set"))
            .and_then(Json::as_array)
            .expect("a set")
            .iter()
            .map(Json::as_port)
            .collect();
        assert_eq!(ports, [Some(22), Some(80)]);
        assert_eq!(expr[1].get("accept"), Some(&Json::Null));
        assert_eq!(parse("[]"), Ok(Json::Array(Vec::new())));
        assert_eq!(parse("{}"), Ok(Json::Object(Vec::new())));
    }

    #[test]
    fn a_port_is_a_whole_number_in_range_and_nothing_else_is() {
        for (written, port) in [
            ("443", Some(443)),
            ("0", Some(0)),
            ("65535", Some(65535)),
            ("65536", None),
            ("-1", None),
            ("1.5", None),
            ("1e2", Some(100)),
            ("\"22\"", None),
        ] {
            assert_eq!(
                parse(written).expect("it is JSON").as_port(),
                port,
                "{written}"
            );
        }
    }

    #[test]
    fn what_is_not_json_is_said_and_not_guessed_at() {
        for broken in [
            "",
            "{",
            "[1,",
            "[1 2]",
            "{\"a\" 1}",
            "{\"a\": 1,}",
            "\"open",
            "\"\\x\"",
            "\"\\u12\"",
            "\"a\u{1}b\"",
            "tru",
            "-",
            "1e999",
            "[] []",
            "@",
        ] {
            assert!(parse(broken).is_err(), "{broken:?} was read");
        }
        let deep = "[".repeat(100) + &"]".repeat(100);
        assert!(parse(&deep).is_err_and(|why| why.contains("nested deeper")));
    }

    proptest::proptest! {
        #[test]
        fn no_text_makes_the_reader_panic(text in "\\PC{0,200}") {
            let _ = parse(&text);
        }

        #[test]
        fn a_string_comes_back_as_it_was_written(text in "\\PC{0,64}") {
            let written: String = text
                .chars()
                .map(|character| match character {
                    '"' => "\\\"".to_owned(),
                    '\\' => "\\\\".to_owned(),
                    control if (control as u32) < 0x20 => format!("\\u{:04x}", control as u32),
                    other => other.to_string(),
                })
                .collect();
            proptest::prop_assert_eq!(parse(&format!("\"{written}\"")), Ok(Json::String(text)));
        }
    }
}
