// SPDX-License-Identifier: Apache-2.0

//! The scan for secrets (the `secrets` stage, decision 0059): what in one
//! file reads as a key, a password or a token, and the list of the findings
//! a test holds on purpose.
//!
//! A secret is found three ways. By a form only a secret has: a private
//! key's armour with a body after it -- its label one the crate's judgement
//! of a private key takes for a key's ([`crate::private_key()`]) --, an age
//! identity of that judgement's shape, the first line of `PuTTY`'s key file
//! where it begins a line, the tokens of the
//! services whose prefix says what they are (GitHub, GitLab, Slack, AWS,
//! Anthropic, `OpenAI`), and a recovery code: 24 words or more in a row, all
//! of one of the two lists codes are written in and 20 of them different.
//! By a value given to a name that says it is one -- password, passphrase, secret, token, an API or
//! private key -- twelve characters or more and at least 3.5 bits of entropy
//! a character; in Rust source only a literal, what follows a name there
//! being otherwise an expression. And by a vault that is not one: a file of a
//! project's key directory, or a vault file that does not open with its
//! magic line.
//!
//! A recovery code is 27 words of one list, 24 that carry its secret and 3
//! that check them, in nine numbered rows of three. A word here is a run of
//! ASCII letters, read in lower case, that is a word of a list or four
//! letters or more of its beginning, as the engine's reader takes it; a
//! word that runs on past a list's word is none. Whatever stands
//! between two -- white space, punctuation, a row's number, a frame, a
//! hyphen, a comment's leader -- parts them, and a word of no list ends a
//! run, as a word of the other list alone ends a run of the one. The scan
//! reads the lists, never the engine: they are `atomos-recovery`'s data,
//! read as text, as this crate depends on no crate of atomos (decision
//! 0059). And it needs no checksum, where the Bech32m key before the code
//! did: 24 words of one list in a row are no prose, which in English and in
//! German puts words like "the", "a", "der" and "und" between, none of them
//! on a list. Markup and code that use the lists' words -- `property`,
//! `margin`, `left`, `true` -- repeat a few of them, where a code's, drawn at
//! random from 2,048, seldom repeat one: 20 different words of 24 tell the
//! two apart.
//!
//! This module is the scan of one file's bytes and nothing around it: which
//! paths and which versions of the history are read, a finding's digest
//! (taken of [`fingerprint_input`]), the list's bookkeeping across files
//! and the report are the CI driver's. It is also the one redaction of
//! evidence ([`withheld`]), which the test kit keeps a QEMU test's record
//! through (roadmap M0.268): in a crate of its own, so that what every
//! crate's tests reach through the test kit is the scan and not the
//! repository's rules, and behind the crate's feature `scan`, the one that
//! links `regex`, so that a program that asks only whether a text holds a
//! private key links none of it.
//!
//! It answers what `ci/secrets.py` answered, character for character. A
//! file is read as Python read it: UTF-16 where a byte order mark says so,
//! else UTF-8, else Latin-1. Every expression matches as Python's `re`
//! matches it, where the `regex` crate would mean otherwise: it has no
//! look-around, so each look-around is a test of the character beside a
//! match, a match it refuses searched for again from the next character, as
//! Python's search moves on; Python's word characters (`\w` and `\b`: the
//! letters, the numbers and `_`, by general category), its white space
//! (`\s`, `str.split` and `str.strip`, which count the four information
//! separators the Unicode `White_Space` property leaves out) and its
//! caseless letters (`i` matches `I`, U+0130 and U+0131, `k` the Kelvin sign, `s`
//! the long s, where the crate folds `i` to `I` alone) are written out here.
//! What remains apart is the Unicode version: the letters and numbers are
//! the crate's (Unicode 16.0), where Python 3.13's are of Unicode 15.1, so a
//! letter Unicode 16.0 assigned beside a token is a word character here.
//!
//! Three answers depart on purpose. A private key's armour is one whose
//! label the crate's one judgement takes for a private key's -- every
//! label that ends `PRIVATE KEY`, and OpenPGP's `PGP PRIVATE KEY BLOCK`
//! --, where `ci/secrets.py` listed six words before `PRIVATE KEY` and let
//! ` BLOCK` follow any of them: a key of another label (`ANY PRIVATE KEY`)
//! is a key, and `RSA PRIVATE KEY BLOCK` is no label any program writes;
//! and `PuTTY`'s key file, which it did not know, is found by its first
//! line. A line is counted as an editor counts
//! it: a line ends at a line feed (`\r\n` included) and nowhere else, for
//! every finding alike and for the rows of the list, where Python's
//! `str.splitlines`, and its universal newlines for the list,
//! also ended one at a carriage return alone, the vertical tab, the form
//! feed, the information separators U+001C to U+001E, U+0085, U+2028 and
//! U+2029, and sent whoever read the finding to a line the editor does not
//! show. Those characters stay white space, so a token or a value beside
//! one is found as beside a space. Every token of a form on a line is
//! found, where Python's `search` found the first alone: a line is longer
//! when fewer characters end it, and a second token on it is no less a
//! secret. The recovery code is the scan's own form: `ci/secrets.py` knew
//! the Bech32m key that went before it.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;

use regex::{Captures, Regex};

use crate::private_key::{AGE_BODY, AGE_CHARACTERS, AGE_PREFIX, Kind, putty_headers};

/// The list of the findings made on purpose, from the repository's root.
pub const ALLOWED: &str = "ci/secrets-allowed.tsv";

/// A project's key directory, where its vault and its passphrase live, and
/// which no repository carries.
const KEY_DIRECTORY: &str = "atomos.project.keys/";

/// The lines a vault file opens with (decision 0012): every entry of one is
/// encrypted, so a file that opens with one is one whose secrets are sealed.
const VAULT_MAGIC: [&str; 3] = [
    "atomos vault",
    "atomos device vault",
    "atomos project vault",
];

/// The lists a recovery code is written in, a word a line, as
/// `atomos-recovery` holds them: English (BIP-39) and German. They are read
/// as data, as this crate depends on no crate of atomos (decision 0059).
const WORD_LISTS: [&str; 2] = [
    include_str!("../../atomos-recovery/data/words/en.txt"),
    include_str!("../../atomos-recovery/data/words/de.txt"),
];

/// The fewest words of one list in a row that are a recovery code: the 24
/// that carry its secret, of the 27 a code is.
const CODE_WORDS: usize = 24;

/// The fewest different words a run of [`CODE_WORDS`] or more holds to be a
/// code. A code's words are drawn at random from 2,048, so 27 of them repeat
/// a word about once in six codes and eight words fewer than once in
/// 10^10; markup and code that happen to use the lists' words -- `property`, `margin`, `left`,
/// `right`, `true`, `false` -- repeat a few of them.
const DIFFERENT_WORDS: usize = 20;

/// Python's white space, as a character class's body: `\s` of `re` and what
/// `str.split` and `str.strip` split at and strip -- Unicode's `White_Space`
/// and the information separators U+001C to U+001F. The same set as
/// [`is_space`].
const SPACE: &str = concat!(
    r"\t\n\x0B\x0C\r\x1C-\x1F\x20\x{85}\x{A0}\x{1680}\x{2000}-\x{200A}",
    r"\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}"
);

/// What the scan found in a file: a secret, or what reads as one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suspect {
    /// Its line, from one; nought for the file as a whole.
    pub line: usize,
    /// What it is, as the finding says it.
    pub what: String,
    /// The text found: what the finding's digest is taken of, through
    /// [`fingerprint_input`].
    pub found: String,
}

/// A token's form: its prefix, then a body of `body`'s characters --
/// exactly `least` of them where `exact`, else `least` or more -- between
/// word boundaries where `bounded`.
#[derive(Debug, Clone, Copy)]
struct Form {
    /// The prefix, as an expression.
    prefix: &'static str,
    /// The body's characters, as a character class's body.
    body: &'static str,
    /// The fewest characters of the body.
    least: usize,
    /// Whether the body has exactly `least` characters.
    exact: bool,
    /// Whether a word boundary stands before the prefix and after the body.
    bounded: bool,
    /// What a token of the form is, as a finding says it.
    what: &'static str,
}

/// The forms only a secret has, as `ci/secrets.py` wrote them; an age
/// identity's in the words of the crate's judgement of a private key, which
/// finds the same ([`crate::private_key()`]).
const FORMS: [Form; 8] = [
    Form {
        prefix: AGE_PREFIX,
        body: AGE_CHARACTERS,
        least: AGE_BODY,
        exact: true,
        bounded: false,
        what: "an age identity",
    },
    Form {
        prefix: "(?:ghp|gho|ghu|ghs|ghr)_",
        body: "A-Za-z0-9",
        least: 36,
        exact: true,
        bounded: true,
        what: "a GitHub token",
    },
    Form {
        prefix: "github_pat_",
        body: "A-Za-z0-9_",
        least: 60,
        exact: false,
        bounded: true,
        what: "a GitHub token",
    },
    Form {
        prefix: "glpat-",
        body: "A-Za-z0-9_-",
        least: 20,
        exact: true,
        bounded: true,
        what: "a GitLab token",
    },
    Form {
        prefix: "xox[abprs]-",
        body: "A-Za-z0-9-",
        least: 10,
        exact: false,
        bounded: true,
        what: "a Slack token",
    },
    Form {
        prefix: "(?:AKIA|ASIA)",
        body: "0-9A-Z",
        least: 16,
        exact: true,
        bounded: true,
        what: "an AWS access key",
    },
    Form {
        prefix: "sk-ant-",
        body: "A-Za-z0-9_-",
        least: 20,
        exact: false,
        bounded: true,
        what: "an Anthropic API key",
    },
    Form {
        prefix: "sk-(?:proj-)?",
        body: "A-Za-z0-9",
        least: 32,
        exact: false,
        bounded: true,
        what: "an OpenAI API key",
    },
];

/// The expressions of the scan, each compiled once.
struct Patterns {
    /// An armour, and the first line of its body: armour alone is what a
    /// parser of keys names, a body is a key. Its group: the label, which
    /// [`Kind::of_label`] judges -- every armour is matched, and one whose
    /// label is no private key's searched past ([`armoured_keys`]).
    armoured: Regex,
    /// A name that says its value is a secret, and the value given to it:
    /// after `=` or `:`, quoted or not, up to white space, a quote, a comma
    /// or a semicolon. Its groups: the name, the operator, the quote, the
    /// value; its look-around is [`named`]'s.
    named: Regex,
    /// What makes a value a word, a path, a placeholder or a reference
    /// rather than a secret.
    placeholder: Regex,
    /// A letter or a number beyond ASCII, by general category: the rest of
    /// Python's `\w`.
    word: Regex,
    /// The forms, each with its expression: the prefix, and the body as its
    /// first group.
    forms: Vec<(Form, Regex)>,
}

/// The expressions, compiled the first time the scan runs, or why one could
/// not be.
static PATTERNS: LazyLock<Result<Patterns, regex::Error>> = LazyLock::new(Patterns::compiled);

/// The words of [`WORD_LISTS`] by their first four letters -- or the whole
/// word, where it has three -- each list's word in its place: one look for
/// a word of the text, where a set a list would take two, read the first
/// time the scan runs. A list's words differ within their first four
/// letters, so each place holds one word at most.
static WORDS: LazyLock<HashMap<&'static str, [Option<&'static str>; 2]>> = LazyLock::new(|| {
    let mut words = HashMap::new();
    for (index, list) in WORD_LISTS.iter().enumerate() {
        for word in list.lines() {
            let key = &word[..word.len().min(PREFIX)];
            words.entry(key).or_insert([None; 2])[index] = Some(word);
        }
    }
    words
});

/// How many letters name a word of a list, as the engine's reader takes
/// them: the first four.
const PREFIX: usize = 4;

/// The word of each list `lower` is, as the engine's reader takes it: the
/// word whole, or four letters or more of its beginning.
fn listed(lower: &str) -> [Option<&'static str>; 2] {
    let Some(words) = WORDS.get(&lower[..lower.len().min(PREFIX)]) else {
        return [None; 2];
    };
    words.map(|word| {
        word.filter(|word| word.starts_with(lower) && (lower.len() >= PREFIX || *word == lower))
    })
}

impl Patterns {
    /// Every expression of the scan, compiled.
    ///
    /// # Errors
    ///
    /// The first expression the regex crate refuses: a mistake in this
    /// module, which the scan says as a finding of every file.
    fn compiled() -> Result<Self, regex::Error> {
        Self::with(&FORMS)
    }

    /// The scan's expressions, compiled with the token forms `forms`.
    ///
    /// # Errors
    ///
    /// The first expression the regex crate refuses.
    fn with(forms: &[Form]) -> Result<Self, regex::Error> {
        Ok(Self {
            armoured: Regex::new(&format!(
                concat!(
                    r"-----BEGIN ((?:[^\n-]|-{{1,4}}[^\n-])*)-----(?:\\n|\n|[{space}])+",
                    r"(?:[A-Za-z][A-Za-z-]*: [^\n]*(?:\\n|\n))*[{space}]*[A-Za-z0-9+/=]{{40,}}"
                ),
                space = SPACE
            ))?,
            named: Regex::new(&format!(
                r#"({})["']?[{SPACE}]*([=:])[{SPACE}]*(["']?)([^{SPACE}"',;]{{12,}})"#,
                caseless("password|passphrase|secret|token|api[_-]?key|private[_-]?key")
            ))?,
            placeholder: Regex::new(&format!(
                r"[$\{{\}}<>()\[\]]|^/|^\*+$|{}",
                caseless("^vault:|example|changeme|dummy|placeholder")
            ))?,
            word: Regex::new(r"^[\p{L}\p{N}]$")?,
            forms: forms
                .iter()
                .map(|form| {
                    let count = if form.exact {
                        format!("{{{}}}", form.least)
                    } else {
                        format!("{{{},}}", form.least)
                    };
                    Regex::new(&format!("{}([{}]{count})", form.prefix, form.body))
                        .map(|pattern| (*form, pattern))
                })
                .collect::<Result<_, _>>()?,
        })
    }
}

/// `words`, an expression of ASCII letters and of signs that are no escape,
/// made to match as Python's `re` matches it under `IGNORECASE`: each letter
/// either case, and the letters beyond ASCII whose lower case is it -- the
/// dotted capital I (U+0130) and the dotless i (U+0131) beside `i`, the
/// Kelvin sign beside `k`, the long s beside `s`.
fn caseless(words: &str) -> String {
    let mut pattern = String::new();
    for character in words.chars() {
        if !character.is_ascii_alphabetic() {
            pattern.push(character);
            continue;
        }
        let lower = character.to_ascii_lowercase();
        pattern.push('[');
        pattern.push(lower);
        pattern.push(lower.to_ascii_uppercase());
        pattern.push_str(match lower {
            'i' => r"\x{130}\x{131}",
            'k' => r"\x{212A}",
            's' => r"\x{17F}",
            _ => "",
        });
        pattern.push(']');
    }
    pattern
}

/// Whether `character` is Python's white space: what `\s`, `str.split` and
/// `str.strip` take for it. The same set as [`SPACE`].
fn is_space(character: char) -> bool {
    matches!(
        character,
        '\t'..='\r'
            | '\x1C'..='\x20'
            | '\u{85}'
            | '\u{A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
    )
}

/// Whether `character` is a word character of Python's `re`: a letter or a
/// number, by general category, or `_`.
fn is_word(patterns: &Patterns, character: char) -> bool {
    if character.is_ascii() {
        return character.is_ascii_alphanumeric() || character == '_';
    }
    patterns.word.is_match(character.encode_utf8(&mut [0; 4]))
}

/// Whether a word boundary of Python's `re` stands at `at` in `text`: a word
/// character on one side of it and none on the other.
fn boundary(patterns: &Patterns, text: &str, at: usize) -> bool {
    let word = |character| is_word(patterns, character);
    let before = text[..at].chars().next_back().is_some_and(word);
    let after = text[at..].chars().next().is_some_and(word);
    before != after
}

/// Every match of `pattern` in `text` that `taken` takes, in order, as
/// Python's `finditer` finds those of the pattern with its look-around:
/// `taken` says where a match it takes ends and what of it is kept, and a
/// match it refuses is searched for again from the character after the
/// match's start, a match taken from its end.
fn search<'t, T>(
    pattern: &Regex,
    text: &'t str,
    mut taken: impl FnMut(&Captures<'t>) -> Option<(usize, T)>,
) -> Vec<T> {
    let mut kept = Vec::new();
    let mut at = 0;
    while let Some(captures) = pattern.captures_at(text, at) {
        let start = captures.get_match().start();
        if let Some((end, value)) = taken(&captures) {
            kept.push(value);
            at = end;
        } else {
            at = start + text[start..].chars().next().map_or(1, char::len_utf8);
        }
    }
    kept
}

/// The values given to a name that says they are secrets in `line`, each
/// as its name, its quote and the value: the matches of [`Patterns::named`]
/// that hold Python's look-around, `(?<![:\w])` before the name and
/// `(?![=>])` after `=`, `(?!:)` after `:`. Its `(?<!:)` before the
/// operator always holds: the character there is of the name, a quote or
/// white space.
fn named<'l>(patterns: &Patterns, line: &'l str) -> Vec<(&'l str, &'l str, &'l str)> {
    search(&patterns.named, line, |captures| {
        let whole = captures.get_match();
        let operator = captures.get(2)?;
        let before = line[..whole.start()].chars().next_back();
        let after = line[operator.end()..].chars().next();
        let refused = before
            .is_some_and(|character| character == ':' || is_word(patterns, character))
            || if operator.as_str() == "=" {
                matches!(after, Some('=' | '>'))
            } else {
                after == Some(':')
            };
        let parts = (
            captures.get(1)?.as_str(),
            captures.get(3)?.as_str(),
            captures.get(4)?.as_str(),
        );
        (!refused).then_some((whole.end(), parts))
    })
}

/// Every token of `form` in `line`, in order, each as Python's `search`
/// finds one: where the form is bounded, a word boundary before it, and its
/// body the longest it can be with a word boundary after it; the next one
/// searched for from its end.
fn tokens<'t>(patterns: &Patterns, form: &Form, pattern: &Regex, line: &'t str) -> Vec<&'t str> {
    search(pattern, line, |captures| {
        let whole = captures.get_match();
        if !form.bounded {
            return Some((whole.end(), whole.as_str()));
        }
        let body = captures.get(1)?;
        if !boundary(patterns, line, whole.start()) {
            return None;
        }
        // The body is ASCII, so each of its bytes is a character's end.
        (body.start() + form.least..=body.end())
            .rev()
            .find(|end| boundary(patterns, line, *end))
            .map(|end| (end, &line[whole.start()..end]))
    })
}

/// Every private key's armour in `text` with the first line of its body,
/// in order, each as where it starts and its text: the matches of
/// [`Patterns::armoured`] whose label [`Kind::of_label`] takes for a private
/// key's, an armour of another label -- a certificate's, a public key's --
/// searched past from its next character.
fn armoured_keys<'t>(patterns: &Patterns, text: &'t str) -> Vec<(usize, &'t str)> {
    search(&patterns.armoured, text, |captures| {
        let whole = captures.get_match();
        Kind::of_label(captures.get(1)?.as_str().as_bytes())
            .map(|_| (whole.end(), (whole.start(), whole.as_str())))
    })
}

/// A run of words of one list.
#[derive(Debug)]
struct Run {
    /// Where its first word starts in the text.
    start: usize,
    /// Where its last word ends.
    end: usize,
    /// How many words it holds.
    words: usize,
    /// The different words among them.
    different: HashSet<&'static str>,
}

/// The recovery codes in `text`, in order, each as where its first word
/// starts and where its last ends: every longest run of [`CODE_WORDS`] words
/// or more of one list, [`DIFFERENT_WORDS`] of them different, found in one
/// pass -- a word a run of ASCII letters, read in lower case, what stands
/// between two parting them -- and a run of words that are on both lists
/// once.
fn recovery_codes(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut codes = Vec::new();
    let mut runs: [Option<Run>; 2] = [None, None];
    let mut lower = String::new();
    let mut at = 0;
    while let Some(start) = bytes[at..]
        .iter()
        .position(u8::is_ascii_alphabetic)
        .map(|offset| at + offset)
    {
        // An ASCII letter is a character of its own in UTF-8: a word's ends
        // are characters' ends.
        at = bytes[start..]
            .iter()
            .position(|byte| !byte.is_ascii_alphabetic())
            .map_or(bytes.len(), |offset| start + offset);
        lower.clear();
        lower.push_str(&text[start..at]);
        lower.make_ascii_lowercase();
        let words = listed(&lower);
        for (run, word) in runs.iter_mut().zip(words) {
            match word {
                Some(word) => {
                    let run = run.get_or_insert_with(|| Run {
                        start,
                        end: at,
                        words: 0,
                        different: HashSet::new(),
                    });
                    run.end = at;
                    run.words += 1;
                    run.different.insert(word);
                }
                _ => ended(run.take(), &mut codes),
            }
        }
    }
    for run in &mut runs {
        ended(run.take(), &mut codes);
    }
    // A run of one list may begin before the other list's and end after it.
    codes.sort_unstable();
    codes
}

/// `run`, ended, put on `codes` where it is a code -- [`CODE_WORDS`] words
/// or more, [`DIFFERENT_WORDS`] of them different -- and not the same run of
/// the other list, ended with it.
fn ended(run: Option<Run>, codes: &mut Vec<(usize, usize)>) {
    if let Some(run) = run
        && run.words >= CODE_WORDS
        && run.different.len() >= DIFFERENT_WORDS
        && codes.last() != Some(&(run.start, run.end))
    {
        codes.push((run.start, run.end));
    }
}

/// The Shannon entropy of `text`, in bits a character, summed as Python's
/// `sum` sums floats -- compensated, Neumaier's way, in the order each
/// character first appears -- so that a value at the bound is judged as
/// `ci/secrets.py` judged it.
#[expect(
    clippy::cast_precision_loss,
    reason = "a count of characters is below 2^53, which a double holds exactly"
)]
fn entropy(text: &str) -> f64 {
    let mut order = Vec::new();
    let mut counts: HashMap<char, usize> = HashMap::new();
    for character in text.chars() {
        let count = counts.entry(character).or_insert(0);
        if *count == 0 {
            order.push(character);
        }
        *count += 1;
    }
    let length = text.chars().count() as f64;
    let (mut sum, mut compensation) = (0.0_f64, 0.0_f64);
    for character in order {
        let share = counts[&character] as f64 / length;
        let term = share * share.log2();
        let total = sum + term;
        if sum.abs() >= term.abs() {
            compensation += (sum - total) + term;
        } else {
            compensation += (term - total) + sum;
        }
        sum = total;
    }
    if compensation != 0.0 && compensation.is_finite() {
        sum += compensation;
    }
    -sum
}

/// Whether `value` reads as a real secret rather than a word, a path, a
/// placeholder or a reference: no variable, template or vault reference,
/// and at least 3.5 bits of entropy a character, the measure of a password
/// nobody chose to be read.
fn random_enough(patterns: &Patterns, value: &str) -> bool {
    !patterns.placeholder.is_match(value) && entropy(value) >= 3.5
}

/// Whether `bytes` are no text: a NUL in their first 8 KiB, where no byte
/// order mark says they are UTF-16.
fn binary(bytes: &[u8]) -> bool {
    bytes[..bytes.len().min(8192)].contains(&0) && !has_utf16_mark(bytes)
}

/// Whether `bytes` open with a byte order mark of UTF-16, either order.
fn has_utf16_mark(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\xFF\xFE") || bytes.starts_with(b"\xFE\xFF")
}

/// The text the scan reads in `bytes`, as Python reads it: UTF-16 where a
/// byte order mark says so, else UTF-8, and a byte that is neither read as
/// itself (Latin-1) -- so that a key written into a file that is not text
/// is still found by its shape. A [`Suspect`]'s line is a line of it.
#[must_use]
pub fn decoded(bytes: &[u8]) -> Cow<'_, str> {
    if let Some(rest) = bytes.strip_prefix(b"\xFF\xFE") {
        return Cow::Owned(utf16(rest, u16::from_le_bytes));
    }
    if let Some(rest) = bytes.strip_prefix(b"\xFE\xFF") {
        return Cow::Owned(utf16(rest, u16::from_be_bytes));
    }
    std::str::from_utf8(bytes).map_or_else(
        |_| Cow::Owned(bytes.iter().copied().map(char::from).collect()),
        Cow::Borrowed,
    )
}

/// `bytes` read as UTF-16 of the byte order `unit` reads, its byte order
/// mark gone, each fault one U+FFFD as Python's decoder replaces it: an
/// unpaired surrogate; and a last byte alone -- which, after a high
/// surrogate that ends the units, is the same fault as it.
fn utf16(bytes: &[u8], unit: fn([u8; 2]) -> u16) -> String {
    let (pairs, _) = bytes.as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().map(|pair| unit(*pair)).collect();
    let mut text: String = char::decode_utf16(units.iter().copied())
        .map(|decoded| decoded.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    if bytes.len() % 2 == 1
        && !units
            .last()
            .is_some_and(|last| (0xD800..0xDC00).contains(last))
    {
        text.push(char::REPLACEMENT_CHARACTER);
    }
    text
}

/// What ends a line, for every finding alike: the line feed, as an editor
/// ends one (a `\r` before it is the line's last character, white space).
/// A text's line `n`, from one, is what stands after its `n - 1`th line
/// feed and before the next.
const LINE_END: char = '\n';

/// The lines of a text counted by [`LINE_END`], as far as the last place
/// asked about: a text's matches are asked about in order, so each line
/// feed is counted once, where counting from the start for each would take
/// time of the square of a text that holds many.
#[derive(Debug, Clone, Copy)]
struct LineCounter<'t> {
    /// The text.
    text: &'t str,
    /// The place counted up to.
    at: usize,
    /// The line of that place, from one.
    line: usize,
}

impl<'t> LineCounter<'t> {
    /// A count of `text`'s lines, at its start.
    fn new(text: &'t str) -> Self {
        Self {
            text,
            at: 0,
            line: 1,
        }
    }

    /// The line, from one, at which `at` stands; counted anew from the
    /// start where `at` is before the place counted up to.
    fn line_at(&mut self, at: usize) -> usize {
        if at < self.at {
            *self = Self::new(self.text);
        }
        self.line += self.text[self.at..at].matches(LINE_END).count();
        self.at = at;
        self.line
    }
}

/// What reads as a secret in `bytes`, the content of the file at `path`:
/// `ci/secrets.py`'s `scan_data`, finding for finding and in its order, but
/// for the departures the module names.
#[must_use]
pub fn scan(path: &str, bytes: &[u8]) -> Vec<Suspect> {
    scanned(&PATTERNS, path, bytes)
}

/// [`scan`] with `patterns`, the scan's expressions or why one could not be
/// compiled: a refused expression is a finding of every file, which says
/// it, and no file passes unread.
fn scanned(patterns: &Result<Patterns, regex::Error>, path: &str, bytes: &[u8]) -> Vec<Suspect> {
    scanned_text(patterns, path, &decoded(bytes), binary(bytes))
}

/// [`scanned`] of `text`, the text of the file at `path`, read as no text
/// where `not_text`.
fn scanned_text(
    patterns: &Result<Patterns, regex::Error>,
    path: &str,
    text: &str,
    not_text: bool,
) -> Vec<Suspect> {
    let mut found = Vec::new();
    if path.starts_with(KEY_DIRECTORY) || path.contains(&format!("/{KEY_DIRECTORY}")) {
        found.push(Suspect {
            line: 0,
            what: "a file of a project's key directory, which holds its vault and passphrase"
                .to_owned(),
            found: path.to_owned(),
        });
    }
    match patterns {
        Ok(patterns) => scan_text(patterns, path, text, not_text, &mut found),
        Err(_) => found.push(Suspect {
            line: 0,
            what: "a file the scan could not read: an expression of the secrets scan is refused \
                   (\u{a7}10); it is the stage's own: mend it in atomos-secret-patterns"
                .to_owned(),
            found: format!("{path}: an expression of the secrets scan is refused"),
        }),
    }
    found
}

/// What reads as a secret in `text`, the text of the file at `path`, put
/// on `found`. In a file that is `not_text`, only the shapes a secret has
/// whatever surrounds it: the names a value is given to are words of text.
#[expect(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "a name's end as Python's `endswith` reads it: `.rs` alone is one, `.RS` none"
)]
fn scan_text(
    patterns: &Patterns,
    path: &str,
    text: &str,
    not_text: bool,
    found: &mut Vec<Suspect>,
) {
    let name = path.rsplit_once('/').map_or(path, |(_, name)| name);
    let first = text.split_once(LINE_END).map_or(text, |(first, _)| first);
    if (name == "vault" || name.ends_with(".vault")) && !VAULT_MAGIC.contains(&first) {
        found.push(Suspect {
            line: 1,
            what: "a vault file that does not open with a vault's magic line, so not sealed"
                .to_owned(),
            found: text.to_owned(),
        });
    }
    let mut counter = LineCounter::new(text);
    for (start, key) in armoured_keys(patterns, text) {
        found.push(Suspect {
            line: counter.line_at(start),
            what: PRIVATE_KEY.to_owned(),
            found: key.to_owned(),
        });
    }
    for start in putty_headers(text.as_bytes()) {
        // The header is ASCII, so its start is a character's.
        let rest = &text[start..];
        let line = rest.split_once(LINE_END).map_or(rest, |(line, _)| line);
        found.push(Suspect {
            line: counter.line_at(start),
            what: PRIVATE_KEY.to_owned(),
            found: line.trim_ascii_end().to_owned(),
        });
    }
    for (start, end) in recovery_codes(text) {
        found.push(Suspect {
            line: counter.line_at(start),
            what: "a recovery code".to_owned(),
            found: text[start..end].to_owned(),
        });
    }
    // Each line is searched for what may be in it at all, read from the
    // whole text: an expression found in no line of it is found in none.
    let forms: Vec<&(Form, Regex)> = patterns
        .forms
        .iter()
        .filter(|(_, pattern)| pattern.is_match(text))
        .collect();
    let values = !not_text && patterns.named.is_match(text);
    if forms.is_empty() && !values {
        return;
    }
    let source = path.ends_with(".rs");
    for (index, line) in text.split(LINE_END).enumerate() {
        for (form, pattern) in &forms {
            for token in tokens(patterns, form, pattern, line) {
                found.push(Suspect {
                    line: index + 1,
                    what: form.what.to_owned(),
                    found: token.to_owned(),
                });
            }
        }
        if !values {
            continue;
        }
        for (name, quote, value) in named(patterns, line) {
            // In source, only a literal: what follows a name there is
            // otherwise an expression.
            if source && quote.is_empty() {
                continue;
            }
            if random_enough(patterns, value) {
                found.push(Suspect {
                    line: index + 1,
                    what: format!("a value given to '{name}' that reads as a real one"),
                    found: value.to_owned(),
                });
            }
        }
    }
}

/// What stands where a secret was: the word a `Debug` of a secret prints
/// in its place (CONTRIBUTING §5d rule 48).
pub const WITHHELD: &str = "<withheld>";

/// What a private key's armour found is called: the scan finds it by its
/// first line and the body's first line after it.
const PRIVATE_KEY: &str = "a private key";

/// The armour's last line begins with this.
const ARMOUR_END: &str = "-----END ";

/// The private key `key`, found in `text`, through the end of its armour's
/// last line -- every line of its body -- or to the text's end where it has
/// none.
fn armoured_whole(text: &str, key: &str) -> String {
    let after = text.find(key).map_or(key, |begins| &text[begins..]);
    let end = after.find(ARMOUR_END).map_or(after.len(), |end| {
        end + after[end..].find(LINE_END).unwrap_or(after.len() - end)
    });
    after[..end].to_owned()
}

/// `bytes`, the content of a file at `path`, as the text the scan reads in
/// them, every secret it finds withheld: the text of each finding replaced
/// by [`WITHHELD`] wherever it stands -- a private key through its
/// armour's last line --, the longest first, and the text
/// scanned again until nothing in it reads as a secret -- each round makes
/// it shorter, since everything the scan finds by its form or its name is
/// longer than the word. Withheld whole where a finding is the file as a
/// whole -- a file of a project's key directory, a scan that could not read
/// -- or where a round changes nothing: a vault that is no vault, found as
/// its whole text, is the word after one round and the same word after the
/// next. The one redaction of what is kept as evidence: what
/// counts as a secret there is what counts as one in the repository.
#[must_use]
pub fn withheld(path: &str, bytes: &[u8]) -> String {
    let mut text = decoded(bytes).into_owned();
    loop {
        // As text whatever bytes it holds: a console a firmware wrote a NUL
        // on still gives values to names.
        let found = scanned_text(&PATTERNS, path, &text, false);
        if found.is_empty() {
            return text;
        }
        if found.iter().any(|suspect| suspect.line == 0) {
            return WITHHELD.to_owned();
        }
        let mut secrets: Vec<String> = found
            .iter()
            .filter(|suspect| !suspect.found.is_empty())
            .map(|suspect| {
                if suspect.what == PRIVATE_KEY {
                    armoured_whole(&text, &suspect.found)
                } else {
                    suspect.found.clone()
                }
            })
            .collect();
        secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
        secrets.dedup();
        let replaced = secrets
            .iter()
            .fold(text.clone(), |text, secret| text.replace(secret, WITHHELD));
        if replaced == text {
            return WITHHELD.to_owned();
        }
        text = replaced;
    }
}

/// What a finding's digest is taken of: `found` with its runs of white
/// space as one space each and none at its ends, as Python's
/// `" ".join(found.split())` makes it, so that a fixture indented anew is
/// the same finding. Its UTF-8 is what is hashed: the scan's text holds no
/// lone surrogate, which Python's `surrogateescape` would have turned back
/// into the byte it stood for.
#[must_use]
pub fn fingerprint_input(found: &str) -> String {
    found
        .split(is_space)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The rows of `text`, the content of [`ALLOWED`]: `path<TAB>digest<TAB>why`
/// each -- the path not empty, the digest sixteen lower-case hexadecimal
/// digits, the why not white space alone -- by their path and digest, each with its line, from
/// one; and what is wrong with any of them, a line each as the list's
/// finding says it, `ci/secrets-allowed.tsv:<line>: <what>`: a row of
/// another shape, and a row of a path and a digest an earlier row named.
/// Comments and blank lines are passed over, and a line ends where the
/// scan's lines end, at a line feed, a `\r` before it taken off with it.
#[must_use]
pub fn allowed_rows(text: &str) -> (BTreeMap<(String, String), usize>, Vec<String>) {
    let mut rows = BTreeMap::new();
    let mut wrong = Vec::new();
    let lines = text
        .split(LINE_END)
        .map(|line| line.strip_suffix('\r').unwrap_or(line));
    for (index, line) in lines.enumerate() {
        let number = index + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let [path, digest, why] = fields.as_slice() else {
            wrong.push(malformed(number));
            continue;
        };
        let hexadecimal = digest.len() == 16
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        // A row that names no file allows nothing and is never found
        // unused: the list would keep it for ever (`ci/secrets.py` kept it).
        if path.is_empty() || !hexadecimal || why.chars().all(is_space) {
            wrong.push(malformed(number));
            continue;
        }
        let key = ((*path).to_owned(), (*digest).to_owned());
        if let Some(earlier) = rows.get(&key) {
            wrong.push(format!(
                "{ALLOWED}:{number}: the row of line {earlier} again; remove it"
            ));
            continue;
        }
        rows.insert(key, number);
    }
    (rows, wrong)
}

/// What is wrong with the row at `number` that is no row's shape.
fn malformed(number: usize) -> String {
    format!(
        "{ALLOWED}:{number}: a row is a path, the digest of a finding and why, a tab between each"
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;
    use regex::Regex;

    use super::{
        FORMS, Form, PATTERNS, Patterns, SPACE, Suspect, WITHHELD, WORD_LISTS, allowed_rows,
        binary, decoded, entropy, fingerprint_input, is_space, is_word, random_enough, scan,
        scanned, withheld,
    };
    use crate::private_key::{AGE_CHARACTERS, age_identities, is_age_character};
    use crate::{Kind, private_key};

    /// The scan's expressions, which compile.
    fn patterns() -> &'static Patterns {
        PATTERNS.as_ref().expect("the scan's expressions compile")
    }

    /// A private key's body, as `ci/secrets.py` builds it: in parts, so
    /// that this file holds none whole.
    const BODY: &str = concat!(
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ",
        "C7VJTUt9Us8cKj"
    );

    /// A private key's armour and body.
    fn key() -> String {
        format!("{}{}\n{BODY}\n", "-----BEGIN ", "PRIVATE KEY-----")
    }

    /// A GitHub token of the form's shape alone.
    fn github_token() -> String {
        ["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat()
    }

    /// A password random enough to be real, made of parts.
    fn password() -> String {
        ["Zq8#vR2!", "mXp4tLw9"].concat()
    }

    /// The words of the list at `index` of [`WORD_LISTS`], in its order.
    fn list(index: usize) -> Vec<&'static str> {
        WORD_LISTS[index].lines().collect()
    }

    /// `count` words of the list at `index`, each picked by its place -- from
    /// the 11th, a step of 337, which is prime to the list's 2048 -- so that
    /// no two are the same and this file holds no run of them, which the
    /// scan would find.
    fn code(index: usize, count: usize) -> Vec<&'static str> {
        let words = list(index);
        (0..count)
            .map(|place| words[(11 + 337 * place) % words.len()])
            .collect()
    }

    /// `words` as a code is shown, in numbered rows of three inside a frame:
    /// each position right-aligned in two places, its word in a column of
    /// nine.
    fn rows(words: &[&str]) -> String {
        words
            .chunks(3)
            .enumerate()
            .flat_map(|(row, three)| {
                let cells: Vec<String> = three
                    .iter()
                    .enumerate()
                    .map(|(column, word)| format!("{:>2} {word:<9}", 3 * row + column + 1))
                    .collect();
                [
                    "\u{2502} ".to_owned(),
                    cells.join(" "),
                    " \u{2502}\n".to_owned(),
                ]
            })
            .collect()
    }

    /// What the scan finds of the code `shown`: its text from its first
    /// word's first letter to its last word's last.
    fn spanned(shown: &str) -> String {
        shown
            .trim_matches(|character: char| !character.is_ascii_alphabetic())
            .to_owned()
    }

    /// What the scan says of `text` at `path`: the `what` of each suspect.
    fn said(path: &str, text: &str) -> Vec<String> {
        scan(path, text.as_bytes())
            .into_iter()
            .map(|suspect| suspect.what)
            .collect()
    }

    /// Whether what `suspect` found begins on its line of `text`: the line
    /// one of the text's, counted from one by its line feeds, and the found
    /// text standing in the text from a place on that line.
    fn begins_on_its_line(text: &str, suspect: &Suspect) -> bool {
        let starts: Vec<usize> = std::iter::once(0)
            .chain(text.match_indices('\n').map(|(at, _)| at + 1))
            .collect();
        suspect
            .line
            .checked_sub(1)
            .and_then(|index| starts.get(index))
            .is_some_and(|start| {
                let rest = &text[*start..];
                let length = rest.find('\n').unwrap_or(rest.len());
                rest.find(&suspect.found).is_some_and(|at| at <= length)
            })
    }

    /// What the scan found in `text` at `path`: `(line, found)` each.
    fn found(path: &str, text: &str) -> Vec<(usize, String)> {
        scan(path, text.as_bytes())
            .into_iter()
            .map(|suspect| (suspect.line, suspect.found))
            .collect()
    }

    /// `text` as Python's `str.encode("utf-16")` writes it: a byte order
    /// mark, then little-endian units.
    fn utf16_le(text: &str) -> Vec<u8> {
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
        bytes
    }

    const VALUE: &str = "a value given to 'password' that reads as a real one";

    #[test]
    fn the_fixed_cases_of_the_python_scan_are_answered_as_it_answered() {
        // Partition by kind, oracle: ci/secrets.py's FIXED, each case with
        // the answer the legacy scan gave.
        let english = code(0, 27);
        let shown = rows(&english);
        let commented =
            |text: &str| -> String { text.lines().flat_map(|line| ["//! ", line, "\n"]).collect() };
        let fixed: Vec<(&str, String, Vec<&str>)> = vec![
            ("key.pem", key(), vec!["a private key"]),
            (
                "key.rs",
                format!("\"-----BEGIN OPENSSH {}\\n{BODY}\"", "PRIVATE KEY-----"),
                vec!["a private key"],
            ),
            (
                "parse.rs",
                format!(
                    "const BEGIN: &str = \"-----BEGIN OPENSSH {}\";",
                    "PRIVATE KEY-----"
                ),
                vec![],
            ),
            (
                "ci.yaml",
                format!("token: {}", github_token()),
                vec![
                    "a GitHub token",
                    "a value given to 'token' that reads as a real one",
                ],
            ),
            (
                "aws.env",
                ["id=AK", "IAIOSFODNN7EXAMPLE"].concat(),
                vec!["an AWS access key"],
            ),
            (
                "app.toml",
                format!("password = \"{}\"", password()),
                vec![VALUE],
            ),
            (
                "app.toml",
                "password = \"${PASSWORD_FROM_THE_VAULT}\"".to_owned(),
                vec![],
            ),
            (
                "app.yaml",
                "password: vault:database-admin-secret".to_owned(),
                vec![],
            ),
            ("x.rs", "let token = next_token(input)?;".to_owned(), vec![]),
            ("x.rs", "Token::Ident(name) => name,".to_owned(), vec![]),
            (
                "unit.txt",
                "LoadCredential=secret:/run/atomos-keyring/give".to_owned(),
                vec![],
            ),
            (
                "x.vault",
                "secret\tnot sealed\n".to_owned(),
                vec!["a vault file that does not open with a vault's magic line, so not sealed"],
            ),
            ("x.vault", "atomos vault\nentry\tAAAA\n".to_owned(), vec![]),
            (
                "paper.txt",
                format!("keep the code:\n{shown}"),
                vec!["a recovery code"],
            ),
            (
                "notes.md",
                english.join(" ").to_uppercase(),
                vec!["a recovery code"],
            ),
            // The documentation's example: fewer words than carry a secret.
            ("recovery.rs", commented(&rows(&english[..23])), vec![]),
            ("key.rs", commented(&shown), vec!["a recovery code"]),
            (
                "x.vault",
                "atomos project vault\nrecipient SHA256:AAAA AAAA AAAA\n".to_owned(),
                vec![],
            ),
            // A digest is no secret.
            (
                "SHA256SUMS",
                format!("{}  gw.qcow2\n", "5d41402abc4b2a76".repeat(4)),
                vec![],
            ),
        ];
        for (path, text, expected) in fixed {
            assert_eq!(said(path, &text), expected, "{path}: {text:?}");
        }
    }

    #[test]
    fn the_fixed_cases_in_files_that_are_not_text_are_answered_as_python_answered() {
        // Partition by encoding, oracle: ci/secrets.py's FIXED_BYTES.
        let mut nul = b"\0\0".to_vec();
        nul.extend(key().as_bytes());
        assert_eq!(scan("blob.bin", &nul)[0].what, "a private key");
        assert_eq!(scan("blob.bin", &nul).len(), 1);
        let marked = utf16_le(&format!("\u{FEFF}{}\n", github_token()));
        let suspects = scan("notes.txt", &marked);
        assert_eq!(
            suspects,
            [Suspect {
                line: 1,
                what: "a GitHub token".to_owned(),
                found: github_token(),
            }]
        );
        let mut named = b"\0\0password=".to_vec();
        named.extend(password().as_bytes());
        assert_eq!(scan("blob.bin", &named), []);
    }

    #[test]
    fn what_is_found_is_the_matched_text_on_its_line() {
        // Oracle: the line an editor shows, counted by line feeds alone for
        // the expressions over the whole text and for those of a line.
        let text = format!("first\n\n{}", key());
        assert_eq!(
            found("a.pem", &text),
            [(3, format!("-----BEGIN PRIVATE KEY-----\n{BODY}"))]
        );
        let shown = rows(&code(0, 27));
        assert_eq!(
            found("paper.txt", &format!("x\x0By\n{shown}")),
            [(2, spanned(&shown))]
        );
        // A recovery code before two private keys: the keys found first, in
        // their order, and the code's line counted anew from the start.
        let text = format!("{shown}\n{}x\n{}", key(), key());
        assert_eq!(
            scan("paper.txt", text.as_bytes())
                .into_iter()
                .map(|suspect| (suspect.line, suspect.what))
                .collect::<Vec<_>>(),
            [
                (11, "a private key".to_owned()),
                (14, "a private key".to_owned()),
                (1, "a recovery code".to_owned()),
            ]
        );
        let text = format!("a\x0Bb\u{2028}c\r\npassword=\"{}\"", password());
        assert_eq!(found("app.txt", &text), [(2, password())]);
        let whole = "secret\tnot sealed";
        assert_eq!(found("vault", whole), [(1, whole.to_owned())]);
        assert_eq!(found("dir/vault", "atomos device vault\n"), []);
        assert_eq!(found("vaults", whole), []);
    }

    #[test]
    fn a_file_of_a_project_s_key_directory_is_found_as_a_whole() {
        // Partition of paths, oracle: in_key_directory.
        for path in [
            "atomos.project.keys/vault",
            "a/b/atomos.project.keys/passphrase",
        ] {
            let suspects = scan(path, b"atomos vault\n");
            assert_eq!(
                suspects,
                [Suspect {
                    line: 0,
                    what:
                        "a file of a project's key directory, which holds its vault and passphrase"
                            .to_owned(),
                    found: path.to_owned(),
                }]
            );
        }
        for path in [
            "xatomos.project.keys/a",
            "atomos.project.keys",
            "a/atomos.project.keysx/b",
        ] {
            assert_eq!(scan(path, b""), [], "{path}");
        }
    }

    #[test]
    fn a_word_character_beside_a_name_or_a_token_is_python_s() {
        // Boundary of `(?<![:\w])` and `\b`, oracle: Python's `re`, whose
        // `\w` is the letters, numbers and `_` by general category -- a
        // combining mark (Mn) and a connector (Pc) are none, which the
        // regex crate's `\w` counts.
        let token = github_token();
        for (before, found) in [
            ("", true),
            (" ", true),
            ("\u{301}", true),
            ("\u{203F}", true),
            ("\u{200D}", true),
            ("\u{FEFF}", true),
            ("x", false),
            ("_", false),
            ("\u{E9}", false),
            ("\u{B2}", false),
            ("\u{4E00}", false),
        ] {
            let text = format!("{before}{token}");
            assert_eq!(said("t.txt", &text).len(), usize::from(found), "{text:?}");
            let text = format!("{token}{before}");
            assert_eq!(said("t.txt", &text).len(), usize::from(found), "{text:?}");
        }
        let secret = password();
        for (before, found) in [
            ("", true),
            ("\u{301}", true),
            ("-", true),
            (":", false),
            ("x", false),
            ("\u{E9}", false),
        ] {
            let text = format!("{before}password={secret}");
            assert_eq!(said("t.txt", &text).len(), usize::from(found), "{text:?}");
        }
    }

    #[test]
    fn a_name_matches_in_python_s_caseless_letters() {
        // Partition of the caseless letters, oracle: Python's `re` under
        // IGNORECASE, which matches `i` to U+0130 and U+0131, `k` to the Kelvin
        // sign and `s` to the long s.
        let secret = password();
        for (name, shown) in [
            ("PASSWORD", "PASSWORD"),
            ("pa\u{17F}\u{17F}word", "pa\u{17F}\u{17F}word"),
            ("to\u{212A}en", "to\u{212A}en"),
            ("pr\u{130}vate_key", "pr\u{130}vate_key"),
            ("pr\u{131}vate-key", "pr\u{131}vate-key"),
            ("API_KEY", "API_KEY"),
            ("apikey", "apikey"),
            ("Passphrase", "Passphrase"),
            ("SECRET", "SECRET"),
        ] {
            assert_eq!(
                said("t.txt", &format!("{name}: {secret}")),
                [format!(
                    "a value given to '{shown}' that reads as a real one"
                )],
                "{name}"
            );
        }
        for name in [
            "pa\u{15B}sword",
            "to\u{138}en",
            "pr\u{EF}vate_key",
            "api__key",
        ] {
            assert_eq!(
                said("t.txt", &format!("{name}: {secret}")),
                Vec::<String>::new(),
                "{name}"
            );
        }
    }

    #[test]
    fn a_refused_look_around_searches_again_from_the_next_character() {
        // State transition of Python's finditer, oracle: Python's `re`: a
        // look-ahead that fails at one start leaves the search to go on at
        // the next character, inside what the relaxed match had spanned.
        let secret = password();
        assert_eq!(
            found("t.txt", &format!("token==password={secret}")),
            [(1, secret.clone())]
        );
        assert_eq!(
            found("t.txt", &format!("token=>password:{secret}")),
            [(1, secret.clone())]
        );
        // A colon before the name: none there, though the name is whole.
        assert_eq!(found("t.txt", &format!("token::password=\"{secret}\"")), []);
        assert_eq!(found("t.txt", &format!("password=={secret}")), []);
        assert_eq!(found("t.txt", &format!("password=>{secret}")), []);
        assert_eq!(found("t.txt", &format!("password::{secret}")), []);
        // Two in a line: the second searched for from the first's end.
        assert_eq!(
            found("t.txt", &format!("secret={secret},token:{secret}")),
            [(1, secret.clone()), (1, secret.clone())]
        );
        // The value runs to white space, a quote, a comma or a semicolon;
        // white space and a quote may stand before it.
        for (text, value) in [
            (format!("password = '{secret}';x"), secret.clone()),
            (
                format!("\"password\"\u{3000}:\u{2003}{secret} x"),
                secret.clone(),
            ),
            (format!("password=\x1F{secret}"), secret.clone()),
        ] {
            assert_eq!(found("t.txt", &text), [(1, value)], "{text:?}");
        }
        assert_eq!(found("t.txt", &format!("password= ' {secret}")), []);
        // The file separator is white space, as a space is.
        assert_eq!(
            found("t.txt", &format!("password=\x1C{secret}")),
            [(1, secret.clone())]
        );
        assert_eq!(found("t.txt", "password=Zq8#vR2!mXp"), []);
    }

    #[test]
    fn a_token_s_body_backs_off_to_the_longest_with_a_boundary_after_it() {
        // Boundary of `\b` after a body of word and non-word characters,
        // oracle: Python's backtracking, which takes the longest body that
        // a boundary ends.
        let slack = ["xo", "xb-abcdefghijkl-mn\u{E9}"].concat();
        assert_eq!(
            found("t.txt", &slack),
            [(1, ["xo", "xb-abcdefghijkl-"].concat())]
        );
        // None ends one: no token.
        let slack = ["xo", "xb-abcdefghijkl\u{E9}"].concat();
        assert_eq!(found("t.txt", &slack), []);
        // An exact body whose end is no boundary: none.
        let gitlab = ["glp", "at-abcdefghij_klmnopqr-"].concat();
        assert_eq!(found("t.txt", &format!("{gitlab} ")), []);
        assert_eq!(found("t.txt", &format!("{gitlab}x")), [(1, gitlab)]);
        let anthropic = ["sk-", "ant-abcdefghijklmnopqrst-uv"].concat();
        assert_eq!(found("t.txt", &anthropic), [(1, anthropic.clone())]);
        let openai = ["sk-", "proj-", &"a1".repeat(16)].concat();
        assert_eq!(found("t.txt", &openai), [(1, openai.clone())]);
        // The project's prefix whose body is cut short: no other way.
        let openai = ["sk-", "proj-", &"a1".repeat(16), "\u{E9}"].concat();
        assert_eq!(found("t.txt", &openai), []);
        let openai = ["sk-", "proja", &"1".repeat(31)].concat();
        assert_eq!(found("t.txt", &openai), [(1, openai.clone())]);
        let github = ["github", "_pat_", &"A".repeat(60), "\u{E9}"].concat();
        assert_eq!(found("t.txt", &github), []);
        let github = ["github", "_pat_", &"A".repeat(60), "-"].concat();
        assert_eq!(found("t.txt", &github), [(1, github[..71].to_owned())]);
        // Every token of a form on a line, each where a boundary stands
        // before it: the first, after a word character, is none.
        let aws = ["AS", "IA", "ABCDEFGHIJKLMNOP"].concat();
        assert_eq!(
            found("t.txt", &format!("x{aws} {aws} {aws}")),
            [(1, aws.clone()), (1, aws.clone())]
        );
        let age = ["AGE-SECRET", "-KEY-1", &"Q".repeat(58)].concat();
        assert_eq!(found("t.txt", &format!("x{age}Q")), [(1, age.clone())]);
    }

    #[test]
    fn a_recovery_code_in_its_rows_is_found_once_from_its_first_word_to_its_last() {
        // Oracle: the specification of recovery_codes -- the rows' numbers,
        // their spaces and the frame part the words -- and the line an
        // editor shows, that of the code's first word.
        let shown = rows(&code(0, 27));
        assert_eq!(shown.lines().count(), 9);
        let text = format!("x\n\n{shown}y\n");
        assert_eq!(
            scan("paper.txt", text.as_bytes()),
            [Suspect {
                line: 3,
                what: "a recovery code".to_owned(),
                found: spanned(&shown),
            }]
        );
    }

    #[test]
    fn a_recovery_code_is_found_however_its_words_are_written_and_parted() {
        // Partition by spelling, by what parts the words and by list,
        // oracle: the specification of recovery_codes.
        let english = code(0, 27);
        let commented: String = english
            .chunks(5)
            .flat_map(|five| ["# ".to_owned(), five.join(" "), "\n".to_owned()])
            .collect();
        for shown in [
            english.join(" "),
            english.join(" ").to_uppercase(),
            english.join("-"),
            code(1, 27).join(" "),
            commented,
        ] {
            assert_eq!(found("t.txt", &shown), [(1, spanned(&shown))], "{shown:?}");
        }
    }

    #[test]
    fn twenty_four_words_of_one_list_are_a_code_and_twenty_three_are_none() {
        // Boundary of the words that carry a code's secret, oracle: the
        // specification of recovery_codes.
        let shown = code(0, 24).join(" ");
        assert_eq!(found("t.txt", &shown), [(1, shown.clone())]);
        assert_eq!(found("t.txt", &code(0, 23).join(" ")), []);
    }

    #[test]
    fn a_run_of_few_different_words_is_no_code_and_one_of_twenty_is() {
        // Boundary of the different words a run holds, oracle: the
        // specification of recovery_codes -- markup of the lists' words,
        // and a code's words with repeats. A frame of markup naming a few of
        // the lists' words again and again: 30 words of five.
        let five = code(0, 5);
        let markup: Vec<String> = five
            .iter()
            .cycle()
            .take(30)
            .map(|word| format!("<{word}>"))
            .collect();
        assert_eq!(found("window.ui", &markup.concat()), []);
        let words = code(0, 20);
        let twenty: Vec<&str> = words.iter().chain(&words[..7]).copied().collect();
        let shown = twenty.join(" ");
        assert_eq!(found("t.txt", &shown), [(1, shown.clone())]);
        let nineteen: Vec<&str> = words[..19].iter().chain(&words[..8]).copied().collect();
        assert_eq!(found("t.txt", &nineteen.join(" ")), []);
    }

    #[test]
    fn a_word_on_no_list_ends_a_run_and_a_word_is_read_whole() {
        // Partition of what stands between a code's words, oracle: the
        // specification of recovery_codes.
        let none = "the";
        assert!(list(0).iter().chain(&list(1)).all(|word| *word != none));
        let words = code(0, 46);
        let halves = format!("{} {none} {}", words[..23].join(" "), words[23..].join(" "));
        assert_eq!(found("t.txt", &halves), []);
        let between: Vec<&str> = words.iter().flat_map(|word| [*word, none]).collect();
        assert_eq!(found("t.txt", &between.join(" ")), []);
        // A word that runs on is the longer word it is, and no word of a
        // list; the first four letters of a word name it, as they name it
        // to the engine's reader, and three name none.
        let longer: Vec<String> = words[..27].iter().map(|word| format!("{word}s")).collect();
        assert_eq!(found("t.txt", &longer.join(" ")), []);
        let long: Vec<&str> = words
            .iter()
            .filter(|word| word.len() > 4)
            .copied()
            .collect();
        assert!(long.len() >= 24, "{long:?}");
        let four = long
            .iter()
            .map(|word| &word[..4])
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(found("t.txt", &four), [(1, four.clone())]);
        let three = long
            .iter()
            .map(|word| &word[..3])
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(found("t.txt", &three), []);
    }

    #[test]
    fn every_longest_run_of_one_list_is_a_code_of_its_own_and_a_run_of_both_lists_one() {
        // Partition by list, oracle: the specification of recovery_codes.
        // Two codes in a file: two findings, each on its line.
        let english = rows(&code(0, 27));
        let german = code(1, 27).join(" ");
        let text = format!("{english}\nthe\n{german}\n");
        assert_eq!(
            found("t.txt", &text),
            [(1, spanned(&english)), (12, german)]
        );
        // Words that are on both lists: one run of each list, found once.
        let lists = (list(0), list(1));
        let shared: Vec<&str> = lists
            .0
            .iter()
            .filter(|word| lists.1.contains(word))
            .copied()
            .collect();
        let both = shared[..24].join(" ");
        assert_eq!(found("t.txt", &both), [(1, both.clone())]);
        // German words around them: the German run is the longer, begun
        // first and ended last, and each list's run is found, in the order
        // they begin.
        let around: Vec<&str> = lists
            .1
            .iter()
            .filter(|word| !shared.contains(word))
            .step_by(41)
            .take(6)
            .copied()
            .collect();
        let text = format!("{} {both} {}", around[..3].join(" "), around[3..].join(" "));
        assert_eq!(found("t.txt", &text), [(1, text.clone()), (1, both)]);
    }

    #[test]
    fn a_value_is_real_by_its_length_its_entropy_and_no_placeholder() {
        // Boundary of length (eleven, twelve) and of entropy (3.5 bits a
        // character), oracle: ci/secrets.py's random_enough under Python
        // 3.13, whose `sum` is compensated.
        assert_eq!(said("t.txt", "password=Zq8#vR2!mXp4"), [VALUE]);
        assert_eq!(said("t.txt", "password=Zq8#vR2!mXp"), Vec::<String>::new());
        // Eight characters once and four twice: 3.5 exactly, as Python
        // sums it; one more of the twice-seen falls below.
        let even = "abcdefghIIJJKKLL";
        assert!(entropy(even) >= 3.5 && entropy(even).to_bits() == 3.5_f64.to_bits());
        assert!(random_enough(patterns(), even));
        assert!(!random_enough(patterns(), "abcdefghIIJJKKLLL"));
        assert_eq!(said("t.txt", &format!("password={even}")), [VALUE]);
        // Python 3.13's sum of the terms, to the last bit, where a plain
        // sum of them ends at 0x400E_C0FD_2D93_2957.
        assert_eq!(
            entropy("s56zc4pz0lx9xf26gk7zx").to_bits(),
            0x400E_C0FD_2D93_2958
        );
        assert_eq!(entropy("aaaaaaaaaaaa").to_bits(), (-0.0_f64).to_bits());
        for placeholder in [
            "${PASSWORD_OF_IT}",
            "{{password_xyz9}}",
            "<Zq8#vR2!mXp4tLw9>",
            "f(Zq8#vR2!mXp4tLw9)",
            "Zq8#vR2!m[Xp4tLw9]",
            "/Zq8#vR2!mXp4tLw9",
            "VAULT:Zq8#vR2!mXp4tLw9",
            "************",
            "Zq8#EXAMPLE!mXp4tLw9",
            "Zq8#ChangeMe!mXp4tLw9",
            "Zq8#Dummy!mXp4tLw9",
            "Zq8#PlaceHolder!mXp4tLw9",
        ] {
            assert!(!random_enough(patterns(), placeholder), "{placeholder}");
        }
        assert!(random_enough(patterns(), "Zq8#vR2!mXp4tLw9/vault:"));
    }

    #[test]
    fn in_rust_source_only_a_literal_is_a_value() {
        // Partition by file kind, oracle: ci/secrets.py.
        let secret = password();
        assert_eq!(
            said("a.rs", &format!("let password = {secret};")),
            Vec::<String>::new()
        );
        assert_eq!(
            said("a.rs", &format!("let password = \"{secret}\";")),
            [VALUE]
        );
        assert_eq!(
            said("a.rs", &format!("let password = '{secret}';")),
            [VALUE]
        );
        assert_eq!(said("a.toml", &format!("password = {secret}")), [VALUE]);
        assert_eq!(said("a.rsx", &format!("password = {secret}")), [VALUE]);
    }

    #[test]
    fn a_file_that_is_no_text_is_searched_for_shapes_alone() {
        // Partition by encoding, oracle: ci/secrets.py's binary and
        // readable.
        let secret = password();
        let mut late = vec![b'x'; 8192];
        late.extend(format!("\0password={secret}").as_bytes());
        assert_eq!(scan("a.bin", &late).len(), 1, "a NUL past 8 KiB");
        assert!(!binary(&late));
        let mut early = late.clone();
        early[8191] = 0;
        assert!(binary(&early), "a NUL at the last byte of 8 KiB");
        assert_eq!(scan("a.bin", &early), []);
        let mut marked = utf16_le(&format!("\0password={secret}"));
        assert!(!binary(&marked));
        assert_eq!(scan("a.txt", &marked).len(), 1, "a NUL in UTF-16");
        marked[0] = 0;
        assert!(binary(&marked));
        let mut token = b"\0".to_vec();
        token.extend(github_token().as_bytes());
        assert_eq!(scan("a.bin", &token).len(), 1);
    }

    #[test]
    fn bytes_are_read_as_python_reads_them() {
        // Partition by encoding and every fault of UTF-16, oracle:
        // Python's `bytes.decode` as ci/secrets.py's readable called it.
        let replacement = "\u{FFFD}";
        for (bytes, text) in [
            (&b"\xFF\xFE"[..], String::new()),
            (b"\xFF\xFEa\x00", "a".to_owned()),
            (b"\xFE\xFF\x00a", "a".to_owned()),
            (b"\xFF\xFE\xFF\xFEa\x00", "\u{FEFF}a".to_owned()),
            (b"\xFF\xFE\x00\xD8", replacement.to_owned()),
            (b"\xFF\xFE\x00\xD8a", replacement.to_owned()),
            (b"\xFF\xFEa", replacement.to_owned()),
            (b"\xFF\xFE\x00\xDC", replacement.to_owned()),
            (b"\xFF\xFE\x00\xD8a\x00", format!("{replacement}a")),
            (
                b"\xFF\xFE\x00\xD8\x00\xD8\x00\xDC",
                format!("{replacement}\u{10000}"),
            ),
            (b"\xFE\xFF\xD8\x00", replacement.to_owned()),
            (
                b"\xFF\xFE\x00\xD8\x00\xDCx",
                format!("\u{10000}{replacement}"),
            ),
            (b"\xEF\xBB\xBFa", "\u{FEFF}a".to_owned()),
            (b"a\xFFb", "a\u{FF}b".to_owned()),
            (b"\xED\xA0\x80", "\u{ED}\u{A0}\u{80}".to_owned()),
            ("\u{E9}".as_bytes(), "\u{E9}".to_owned()),
        ] {
            assert_eq!(decoded(bytes), text, "{bytes:?}");
        }
    }

    /// Verifies: REQ-CI-26. Technique: partition. Oracle: specification.
    #[test]
    fn a_line_ends_at_a_line_feed_and_nowhere_else() {
        // Partition of the characters a Unicode line splitter ends a line
        // at (each, then `\r\n` and `\n`), oracle: the line an editor
        // shows, one more than the line feeds before the finding.
        let aws = ["AK", "IA", "IOSFODNN7EXAMPLE"].concat();
        let github = github_token();
        for between in [
            "\x0B", "\x0C", "\r", "\x1C", "\x1D", "\x1E", "\u{85}", "\u{2028}", "\u{2029}",
        ] {
            // Both tokens kept, on the one line, in the order of the forms:
            // a character that ends no line is white space beside a token,
            // as a space is.
            let text = format!("{aws}{between}{github}");
            assert_eq!(
                found("t.txt", &text),
                [(1, github.clone()), (1, aws.clone())],
                "{text:?}"
            );
            let text = format!("x\n{between}{between}{aws}{between}{aws}\n");
            assert_eq!(
                found("t.txt", &text),
                [(2, aws.clone()), (2, aws.clone())],
                "{text:?}"
            );
        }
        let text = format!("a\r\nb\n\r\n{aws}\r\n");
        assert_eq!(found("t.txt", &text), [(4, aws.clone())]);
        // The scan_secrets fuzz target's crash found in QA's pre-check: a
        // line feed after 35 record separators, the key before it on the
        // file's first line.
        let crash = concat!(
            "\x1EAKIAIHVA",
            "\x1E\x1E\x1E\x1E\x1E\x1E\x1E\x1E\x1E\x1E\x1E\x1E\x1E\x1E\x1E\x1E",
            "\x1E\x1E\x1E\x1E\x1E\x1E\x1E\x1E\x1E\x1E\x1E\x1E\x1E\x1E\x1EA",
            "\x1E\x1E\x1EAK",
            "IAIHVATQVATEAATAAA\n"
        );
        assert_eq!(crash.matches('\x1E').count(), 35);
        assert_eq!(
            scan("crates/a/src/lib.rs", crash.as_bytes()),
            [Suspect {
                line: 1,
                what: "an AWS access key".to_owned(),
                found: ["AK", "IAIHVATQVATEAATAAA"].concat(),
            }]
        );
        // The same in UTF-16: its line feeds are counted in the text read.
        let marked = utf16_le(&format!("\u{2028}\n\x0B{aws}"));
        assert_eq!(
            scan("t.txt", &marked),
            [Suspect {
                line: 2,
                what: "an AWS access key".to_owned(),
                found: aws.clone(),
            }]
        );
        // A value after a former line end is still found: the white space
        // after `:` runs on to it, so it is the value given to the first
        // name, the second name with it.
        let secret = password();
        assert_eq!(
            found("t.txt", &format!("token:\x0Bpassword={secret}")),
            [(1, format!("password={secret}"))]
        );
    }

    #[test]
    fn python_s_white_space_is_one_set_in_both_spellings() {
        // Exhaustive over every character, oracle: Python's `str.isspace`,
        // whose 29 characters are listed in is_space.
        let class = Regex::new(&format!("^[{SPACE}]$")).expect("a class");
        let mut spaces = 0;
        for character in (0..=0x10_FFFF).filter_map(char::from_u32) {
            let listed = is_space(character);
            assert_eq!(
                class.is_match(&character.to_string()),
                listed,
                "{character:?}"
            );
            spaces += usize::from(listed);
        }
        assert_eq!(spaces, 29);
        let word = |character| is_word(patterns(), character);
        assert!(!word('\u{301}') && word('\u{E9}') && word('\u{B2}') && !word('-'));
    }

    #[test]
    fn a_finding_s_white_space_is_one_space_for_its_digest() {
        // Partition of white space, oracle: Python's " ".join(text.split()).
        assert_eq!(
            fingerprint_input("  a \t\n b\x1C\x1Fc\u{3000}d\u{85}  "),
            "a b c d"
        );
        assert_eq!(fingerprint_input("a\u{200B}b"), "a\u{200B}b");
        assert_eq!(fingerprint_input(""), "");
        assert_eq!(fingerprint_input(" \n "), "");
        let key = key();
        let indented = key.replace('\n', "\n    ");
        assert_eq!(fingerprint_input(&key), fingerprint_input(&indented));
    }

    #[test]
    fn the_list_s_rows_are_read_and_its_wrong_rows_said_by_line() {
        // Partition of rows, oracle: the specification of allowed_rows, a
        // row a line, a line ended by a line feed alone.
        let text = concat!(
            "# a comment\n",
            "\n",
            "a.rs\t5d41402abc4b2a76\twhy\r\n",
            "b.rs\t0123456789ABCDEF\twhy\r\n",
            "c.rs\t5d41402abc4b2a76\n",
            "d.rs\t5d41402abc4b2a76\t \t\n",
            "e.rs\t0123456789abcde\twhy\n",
            "f.rs\t5d41402abc4b2a76\t\u{3000}\n",
            "a.rs\t5d41402abc4b2a76\tagain\n",
            "a.rs\tfedcba9876543210\tanother\n",
            "g.rs\t0123456789abcdeg\twhy\n",
            // A carriage return alone ends no line: one row of five fields.
            "h.rs\t5d41402abc4b2a76\twhy\rh.rs\tfedcba9876543210\twhy\n",
            "\r\n",
            "\t5d41402abc4b2a76\ta row that names no file",
        );
        let (rows, wrong) = allowed_rows(text);
        assert_eq!(
            rows.into_iter().collect::<Vec<_>>(),
            [
                (("a.rs".to_owned(), "5d41402abc4b2a76".to_owned()), 3),
                (("a.rs".to_owned(), "fedcba9876543210".to_owned()), 10),
            ]
        );
        let shape = "a row is a path, the digest of a finding and why, a tab between each";
        assert_eq!(
            wrong,
            [
                format!("ci/secrets-allowed.tsv:4: {shape}"),
                format!("ci/secrets-allowed.tsv:5: {shape}"),
                format!("ci/secrets-allowed.tsv:6: {shape}"),
                format!("ci/secrets-allowed.tsv:7: {shape}"),
                format!("ci/secrets-allowed.tsv:8: {shape}"),
                "ci/secrets-allowed.tsv:9: the row of line 3 again; remove it".to_owned(),
                format!("ci/secrets-allowed.tsv:11: {shape}"),
                format!("ci/secrets-allowed.tsv:12: {shape}"),
                format!("ci/secrets-allowed.tsv:14: {shape}"),
            ]
        );
        assert_eq!(allowed_rows(""), (BTreeMap::new(), Vec::new()));
    }

    #[test]
    fn a_refused_expression_is_a_finding_of_every_file_that_names_it() {
        // Oracle: the specification of `scanned`, the commit stage's form --
        // a refused expression is said, the file not passed unread -- for a
        // file with a secret and one without; the expression is one the
        // crate refuses, made at run time.
        let open = "(".to_owned();
        let refused = Regex::new(&open).map(|_| ()).expect_err("refused");
        for (path, text) in [("a.txt", "nothing\n"), ("b.txt", "ghp_0123456789")] {
            let found = scanned(&Err(refused.clone()), path, text.as_bytes());
            assert_eq!(found.len(), 1, "{path}");
            assert_eq!(found[0].line, 0);
            assert!(
                found[0].what.starts_with(
                    "a file the scan could not read: an expression of the secrets scan is refused"
                ),
                "{}",
                found[0].what
            );
            assert_eq!(
                found[0].found,
                format!("{path}: an expression of the secrets scan is refused")
            );
        }
        // The scan's own expressions compile, and a clean file is clean.
        assert_eq!(scanned(&Patterns::compiled(), "a.txt", b"nothing\n"), []);
        // A token form whose prefix the crate refuses: the scan's
        // expressions are refused as a whole, not compiled without it.
        let unclosed = Form {
            prefix: "(",
            ..FORMS[0]
        };
        assert!(Patterns::with(&[FORMS[1], unclosed]).is_err());
        assert!(Patterns::with(&FORMS).is_ok());
    }

    #[test]
    fn every_secret_the_scan_finds_is_withheld_and_the_rest_is_kept() {
        // Technique: example, one of each way a secret is found, a private
        // key as PEM writes one -- its body on lines of 64 characters, its
        // armour closed -- and a NUL a firmware wrote on the console.
        // Oracle: the scan itself -- what is withheld is what it finds, a
        // key through its armour's last line, and the text around it is
        // kept as it was.
        let token = github_token();
        let password = password();
        let armour = |word: &str| format!("-----{word} {}", "PRIVATE KEY-----");
        let closed = format!(
            "{}\n{BODY}\n{BODY}\n{BODY}\n{}",
            armour("BEGIN"),
            armour("END")
        );
        let console = format!(
            "[  OK  ] Reached target multi-user.target.\n\0said {token} once\n\
             password = \"{password}\"\n{closed}\nTESTD summary 12 ok\n"
        );
        let kept = withheld("console.log", console.as_bytes());
        assert!(scan("console.log", kept.as_bytes()).is_empty(), "{kept}");
        assert_eq!(
            kept,
            format!(
                "[  OK  ] Reached target multi-user.target.\n\0said {WITHHELD} once\n\
                 password = \"{WITHHELD}\"\n{WITHHELD}\nTESTD summary 12 ok\n"
            )
        );
        assert!(!kept.contains(BODY), "no line of the key's body");
        // A key whose armour the console never closed: to its end.
        assert_eq!(
            withheld(
                "console.log",
                format!("before\n{}after\n", key()).as_bytes()
            ),
            format!("before\n{WITHHELD}")
        );
        let plain = "a console that says nothing secret\n";
        assert_eq!(withheld("console.log", plain.as_bytes()), plain);
    }

    #[test]
    fn a_file_that_is_a_secret_as_a_whole_is_withheld_whole() {
        // Technique: equivalence classes of a finding of the file as a
        // whole. Oracle: the scan's findings of line nought -- a file of a
        // project's key directory -- and of a vault that is no vault, its
        // whole text, which no round of replacing makes any shorter.
        assert_eq!(
            withheld("p/atomos.project.keys/passphrase", b"nothing to see\n"),
            WITHHELD
        );
        assert_eq!(withheld("gw.vault", b"not sealed\n"), WITHHELD);
        assert_eq!(withheld("gw.vault", b""), WITHHELD);
    }

    /// Verifies: REQ-SEC-256. Technique: equivalence classes of an
    /// armour's label -- one the scan's former expression listed, one it did
    /// not that ends `PRIVATE KEY`, one it took that is no label, a
    /// certificate's before a key's on one line. Oracle: the one judgement
    /// of a private key's label ([`Kind::of_label`]) -- the scan finds an
    /// armour with a body where its label is a key's, and only there.
    #[test]
    fn an_armour_is_a_key_s_where_the_one_judgement_takes_its_label_for_one() {
        let armour = |label: &str| format!("{}{label}-----\n{BODY}\n", "-----BEGIN ");
        for label in [
            "PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "PGP PRIVATE KEY BLOCK",
            "ANY PRIVATE KEY",
        ] {
            assert_eq!(said("a.pem", &armour(label)), ["a private key"], "{label}");
            assert!(private_key(armour(label).as_bytes()).is_some(), "{label}");
        }
        for label in ["CERTIFICATE", "RSA PRIVATE KEY BLOCK", "PUBLIC KEY"] {
            assert_eq!(
                said("a.pem", &armour(label)),
                Vec::<String>::new(),
                "{label}"
            );
            assert_eq!(private_key(armour(label).as_bytes()), None, "{label}");
        }
        // A certificate's opening before a key's on one line: the key's
        // armour found from its own opening, as the judgement finds it.
        let both = format!(
            "{}CERTIFICATE----- {}",
            "-----BEGIN ",
            armour("EC PRIVATE KEY")
        );
        assert_eq!(
            found("a.pem", &both),
            [(1, format!("{}EC PRIVATE KEY-----\n{BODY}", "-----BEGIN "))]
        );
        assert_eq!(private_key(both.as_bytes()), Some(Kind::Ec));
    }

    /// Verifies: REQ-SEC-256. Technique: equivalence classes of where
    /// `PuTTY`'s first line stands -- a file's first line, after white space
    /// on a later line, after a word -- and of its version. Oracle: `PuTTY`'s
    /// `sshpubk.c`, whose first line names the file, and the one judgement
    /// of it: found where it begins its line, as a private key, withheld to
    /// the text's end, which no armour's last line closes.
    #[test]
    fn putty_s_key_file_is_found_by_its_first_line_and_withheld_to_the_end() {
        let header = ["PuTTY-User", "-Key-File-3: ssh-ed25519"].concat();
        let file = format!("{header}\r\nEncryption: none\r\nPrivate-Lines: 1\r\nAAAAIGv\r\n");
        assert_eq!(
            scan("id.ppk", file.as_bytes()),
            [Suspect {
                line: 1,
                what: "a private key".to_owned(),
                found: header.clone(),
            }]
        );
        assert_eq!(
            found("t.txt", &format!("x\n  {header}\n")),
            [(2, header.clone())]
        );
        assert_eq!(found("t.txt", &format!("see {header}\n")), []);
        assert_eq!(
            withheld("console.log", format!("before\n{file}").as_bytes()),
            format!("before\n{WITHHELD}")
        );
    }

    /// Verifies: REQ-SEC-256. Technique: exhaustive over every byte.
    /// Oracle: the age form's character class as the regex crate reads it
    /// -- the scan's expression and the judgement's test of a byte are one
    /// set.
    #[test]
    fn an_age_identity_s_characters_are_one_set_in_both_spellings() {
        let class = Regex::new(&format!("^[{AGE_CHARACTERS}]$")).expect("a class");
        for byte in 0..=u8::MAX {
            let text = [byte];
            let matched = std::str::from_utf8(&text).is_ok_and(|text| class.is_match(text));
            assert_eq!(matched, is_age_character(byte), "{byte:#04x}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_are_scanned_and_every_suspect_is_on_a_line_of_them(
            bytes in proptest::collection::vec(any::<u8>(), 0..600),
            path in "[a-z/.]{0,12}(\\.rs|\\.vault|/vault|)",
        ) {
            // Property, oracle: the invariant that the scan answers every
            // input and that what it found begins on the line it names, a
            // line of the text it read as an editor counts them.
            let text = decoded(&bytes);
            for suspect in scan(&path, &bytes) {
                prop_assert!(begins_on_its_line(&text, &suspect), "{suspect:?} in {text:?}");
                prop_assert!(!suspect.found.is_empty() || suspect.line == 1);
            }
        }

        #[test]
        fn whatever_is_withheld_reads_as_no_secret_and_a_token_in_it_is_gone(
            bytes in proptest::collection::vec(any::<u8>(), 0..600),
            path in "[a-z/.]{0,12}(\\.rs|\\.log)",
            before in "[ -~\n]{0,80}",
        ) {
            // Property, oracle: the scan -- withheld text, scanned again,
            // finds nothing, whatever bytes were handed; and metamorphic:
            // a token set into any text is not in what is kept of it.
            let kept = withheld(&path, &bytes);
            prop_assert!(scan(&path, kept.as_bytes()).is_empty(), "{kept:?}");
            let token = github_token();
            let text = format!("{before} {token} ");
            let kept = withheld("console.log", text.as_bytes());
            prop_assert!(!kept.contains(&token), "{kept:?}");
            prop_assert!(kept.contains(WITHHELD), "{kept:?}");
        }

        #[test]
        fn the_scan_and_the_one_judgement_agree_on_the_kinds_both_know(
            before in "[ -\\[\\]-~\n]{0,60}",
            label in "(|ENCRYPTED |RSA |EC |DSA |OPENSSH |[A-Z]{1,6} )PRIVATE KEY|PGP PRIVATE KEY BLOCK|CERTIFICATE|PUBLIC KEY",
            separator in "( |\n|\\\\n|\t){1,3}",
            body in "[A-Za-z0-9+/]{0,60}",
            age in "[0-9A-Za-z]{50,60}",
            after in "[ -\\[\\]-~\n]{0,60}",
        ) {
            // Differential, oracle: the one judgement of a private key --
            // an armour whose label is a key's is a key to the judgement
            // where its first line stands alone, and every armour the scan
            // finds, its body of forty characters after it, is one to the
            // judgement, wherever it stands; an age identity is one to both
            // or to neither.
            let opening = format!("{}{label}-----", "-----BEGIN ");
            let alone = format!("{before}\n{opening}\n{after}");
            prop_assume!(scan("t.txt", format!("{before}\n{after}").as_bytes()).is_empty());
            prop_assume!(private_key(format!("{before}\n{after}").as_bytes()).is_none());
            prop_assert_eq!(
                private_key(alone.as_bytes()).is_some(),
                Kind::of_label(label.as_bytes()).is_some()
            );
            let inside = format!("{before}{opening}{separator}{body}{after}");
            let scanned = said("t.txt", &inside).contains(&"a private key".to_owned());
            prop_assert!(!scanned || private_key(inside.as_bytes()).is_some(), "{:?}", inside);
            let text = format!("{before}{}{age}{after}", "AGE-SECRET-KEY-1");
            let scanned = said("t.txt", &text).contains(&"an age identity".to_owned());
            prop_assert_eq!(scanned, age_identities(text.as_bytes()).next().is_some(), "{:?}", text);
        }

        #[test]
        fn a_token_anywhere_in_any_text_is_found_on_its_line(
            before in "[ -~\n\u{e9}\u{301}]{0,80}",
            after in "[ -~\n]{0,80}",
        ) {
            // Metamorphic, oracle: the invariant that a token set apart by
            // white space is found whatever text surrounds it.
            let token = github_token();
            let text = format!("{before} {token} {after}");
            let line = before.matches('\n').count() + 1;
            let suspects = scan("t.txt", text.as_bytes());
            prop_assert!(
                suspects.iter().any(|suspect| suspect.line == line && suspect.found == token),
                "{suspects:?}"
            );
        }
    }
}
