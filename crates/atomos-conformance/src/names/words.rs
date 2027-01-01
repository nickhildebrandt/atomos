// SPDX-License-Identifier: Apache-2.0

//! §5d rules 14 and 15: an identifier is made of words, written out and in
//! British English.
//!
//! An identifier is split into its words as its case and its underscores
//! join them -- `HTTPServer` is `HTTP` and `Server`, `x86_64` is `x86` and
//! `64` -- and a word fails, in any case, where it is an abbreviation the
//! glossary does not list (`idx`, `msg`, `buf`, `cfg`, `err`, `img`), an
//! `-ize` or `-yze` stem (`normalize`, `analyze`; not `size`, `seize` or
//! `prize`) or an American form of a word whose British one differs
//! (`color`, `center`, `dialed`, `armor` and the like). A name another API
//! or a program fixes is on `ci/foreign-words.tsv`, with who fixes it: the
//! words as an identifier writes them, joined by underscores, matched in
//! any case -- or exactly as written, where the entry has a capital
//! (`Err`) -- in every file, or in one file alone as `<path>:<words>`; or a
//! file's path, which the rule does not read. A row that covers nothing is
//! a finding, so that the list only shrinks. One finding is said for an
//! identifier, of its first word no row covers.
//!
//! Every Rust file under `crates/` and `fuzz/targets/` is read, its tests
//! too, as the compiler's lexer reads it: comments, literals, attributes
//! and lifetimes are no identifier; a macro's name is read where it is
//! defined, not where it is invoked, and a method's where it is defined,
//! not where it is called on a value, as another API fixes both.
//!
//! It ports the shell's `check_identifier_words`, whose expressions over
//! the text it reads alike, but where the text is not the code: a comment
//! nested in a comment, an attribute whose brackets nest deeper than two
//! and a macro invoked with a space before its `!` are read as the
//! compiler reads them; a raw identifier, `r#type`, is its word. The list
//! absent, which the script read as no list, is a finding (D8), as is a
//! file the lexer refuses, and a row that names nothing before its tab.
//!
//! Measurement 0182 classes this a rule with no construction: the
//! positive form is a dictionary of the words allowed, which the queued
//! lane 01-standardslanguage builds. Ported as it is, its findings the
//! script's.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::Exceptions;
use crate::flat::{Delimiter, Ident, Stream, Token};
use crate::gtk::is_invoked;
use crate::syntax::{is_punct, is_rust, lexed, place};
use crate::unsafety::{attribute, unread};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-NAMES-1";

/// The names another API or a program fixes, each with who fixes it.
const LIST: Exceptions = Exceptions {
    path: "ci/foreign-words.tsv",
    reason: "who fixes it",
    unused: "no identifier it covers carries",
};

/// Where the Rust files are.
const SOURCES: &[&str] = &["crates/", "fuzz/targets/"];

/// What the rule reads: the Rust files and the list.
const PLACES: &[&str] = &["crates/", "fuzz/targets/", LIST.path];

/// The abbreviations the glossary does not list.
const ABBREVIATIONS: [&str; 6] = ["idx", "msg", "buf", "cfg", "err", "img"];

/// The American forms of words whose British forms differ, but the `-ize`
/// and `-yze` stems, which [`is_american`] reads by their endings.
const AMERICAN: [&str; 39] = [
    "color",
    "colors",
    "colored",
    "coloring",
    "center",
    "centers",
    "centered",
    "behavior",
    "behaviors",
    "armor",
    "armored",
    "armors",
    "dialed",
    "dialing",
    "labeled",
    "labeling",
    "canceled",
    "canceling",
    "modeled",
    "modeling",
    "traveled",
    "traveling",
    "signaled",
    "signaling",
    "leveled",
    "fueled",
    "totaled",
    "catalog",
    "catalogs",
    "favor",
    "favors",
    "favorite",
    "honor",
    "honors",
    "gray",
    "grays",
    "fulfill",
    "fulfills",
    "enrollment",
];

/// What follows an `-iz` stem's `iz`.
const IZ_ENDINGS: [&str; 9] = [
    "e", "ed", "es", "er", "ers", "ing", "ation", "ations", "able",
];

/// What follows a `-yz` stem's `yz`.
const YZ_ENDINGS: [&str; 5] = ["e", "ed", "es", "er", "ing"];

/// English words that end as an `-ize` stem does.
const ENGLISH: [&str; 7] = [
    "seize", "seized", "seizes", "seizing", "prize", "prizes", "capsize",
];

/// The list of the breakers and passers: one name std fixes.
const LISTED: (&str, &str) = (LIST.path, "# The cases' list.\nErr\tstd's Result::Err\n");

/// A source that carries the list's one name.
const RESULT: (&str, &str) = ("crates/atomos-a/src/result.rs", "fn f() { Err(()) }");

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every identifier is made of words written out, in British English, but the names \
            ci/foreign-words.tsv says another API or a program fixes",
    verifies: &["REQ-CI-47"],
    // A rule (measurement 0182), with no construction: the positive form
    // is a dictionary of the words allowed, the queued lane
    // 01-standardslanguage's. Ported as it is, with the script's findings.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Tokens,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "an abbreviation the glossary does not list",
            files: &[
                LISTED,
                RESULT,
                ("crates/atomos-a/src/lib.rs", "let idx = 0;"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "whose idx is an abbreviation the glossary does not list",
            }]),
        },
        Breaker {
            name: "an American spelling in a type's name",
            files: &[
                LISTED,
                RESULT,
                ("crates/atomos-a/src/lib.rs", "struct ColorScheme;"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "whose Color is an American spelling",
            }]),
        },
        Breaker {
            name: "an -ize stem and a -yze stem in a test",
            files: &[
                LISTED,
                RESULT,
                (
                    "crates/atomos-a/tests/case.rs",
                    "fn normalize_path() {}\nfn analyzer() {}",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/tests/case.rs",
                    line: 1,
                    says: "whose normalize is an American spelling",
                },
                Expected {
                    path: "crates/atomos-a/tests/case.rs",
                    line: 2,
                    says: "whose analyzer is an American spelling",
                },
            ]),
        },
        Breaker {
            name: "an abbreviation in capitals in a fuzz target",
            files: &[
                LISTED,
                RESULT,
                ("fuzz/targets/read_x.rs", "const MAX_MSG_LEN: usize = 1;"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read_x.rs",
                line: 1,
                says: "whose MSG is an abbreviation the glossary does not list",
            }]),
        },
        Breaker {
            name: "a word the list writes with a capital, in lower case",
            files: &[
                LISTED,
                RESULT,
                ("crates/atomos-a/src/lib.rs", "fn map_err() {}"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "whose err is an abbreviation the glossary does not list",
            }]),
        },
        Breaker {
            name: "a word the list covers in another file alone",
            files: &[
                (
                    LIST.path,
                    "crates/atomos-a/src/other.rs:msg\tthe kernel's MSG_ flags\n",
                ),
                ("crates/atomos-a/src/other.rs", "const MSG_PEEK: i32 = 2;"),
                ("crates/atomos-a/src/lib.rs", "const MSG_PEEK: i32 = 2;"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "whose MSG is an abbreviation the glossary does not list",
            }]),
        },
        Breaker {
            name: "a word the list covers in a file alone, read before another",
            files: &[
                (
                    LIST.path,
                    "crates/atomos-a/src/a.rs:msg\tthe kernel's MSG_ flags\n",
                ),
                ("crates/atomos-a/src/a.rs", "const MSG_PEEK: i32 = 2;"),
                ("crates/atomos-a/src/lib.rs", "const MSG_PEEK: i32 = 2;"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "names MSG_PEEK, whose MSG is an abbreviation the glossary does not list: write the word out, in British English; a name another API or a program fixes goes on",
            }]),
        },
        Breaker {
            name: "a row that covers nothing",
            files: &[
                (LIST.path, "Err\tstd's Result::Err\ncolor_stop\tGSK's\n"),
                RESULT,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/foreign-words.tsv",
                line: 2,
                says: "lists color_stop, which no identifier it covers carries: take the row out, the list only shrinks",
            }]),
        },
        Breaker {
            name: "a row without who fixes it",
            files: &[(LIST.path, "Err\n"), RESULT],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/foreign-words.tsv",
                line: 1,
                says: "lists Err without all of its columns: write what it excepts, a tab, then who fixes it",
            }]),
        },
        Breaker {
            name: "no list",
            files: &[RESULT],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/foreign-words.tsv",
                line: 0,
                says: "is no file of the tree, and the rule reads its exceptions there: restore the list -- its header alone, where nothing is excepted",
            }]),
        },
        Breaker {
            name: "no Rust file of the crates to read",
            files: &[LISTED, ("fuzz/targets/read_x.rs", "fn f() { Err(()) }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/",
                line: 0,
                says: "holds no Rust file to read",
            }]),
        },
        Breaker {
            name: "a Rust file that does not lex",
            files: &[
                LISTED,
                RESULT,
                ("crates/atomos-a/src/lib.rs", "fn f() { \"open }"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "British words, the names the list covers, and what is no identifier",
        files: &[
            (
                LIST.path,
                "# The cases' list.\n\nErr\tstd's Result::Err\nserialize\tserde's Serialize\n\
                 qemu_img\tthe program qemu-img\ncrates/atomos-a/src/pam.rs:err\tLinux-PAM's \
                 PAM_AUTH_ERR\ncrates/atomos-a/src/generated.rs\tthe Wayland protocols' names\n",
            ),
            RESULT,
            (
                "crates/atomos-a/src/lib.rs",
                "use serde::Serialize;\nfn colour_scheme(behaviour: u8) -> Result<(), ()> { \
                 Err(()) }\nfn normalise(size: u8, resize: u8, seize: u8) {}\n\
                 // let idx = color;\nconst A: &str = \"msg\";\n\
                 /* fn center() {} */\n#[cfg(feature = \"color\")]\n#[doc = \"buf\"]\n\
                 fn f<'buf>(x: &'buf u8) { img!(x); x.color(); value.normalize(); }\n\
                 fn qemu_img() {}\nlet r#colour = 0;\nlet number = 1_u8;\n\
                 /* a comment /* nested */ idx, which the script read as code */\n",
            ),
            ("crates/atomos-a/src/pam.rs", "const PAM_AUTH_ERR: i32 = 7;"),
            ("crates/atomos-a/src/generated.rs", "fn set_color() {}"),
            ("crates/atomos-a/data/a.txt", "color idx"),
        ],
        links: &[],
    }]),
};

/// The words of `identifier`, as its case and its underscores join them:
/// a run of capitals but the last before a small letter, or a capital or
/// none followed by small letters and digits; anything else between them
/// joins two words.
fn humps(identifier: &str) -> Vec<&str> {
    let bytes = identifier.as_bytes();
    let mut humps = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let capitals = bytes[at..]
            .iter()
            .take_while(|byte| byte.is_ascii_uppercase())
            .count();
        let small = bytes.get(at + capitals).is_some_and(u8::is_ascii_lowercase);
        if capitals > 1 || (capitals == 1 && !small) {
            let end = if small {
                at + capitals - 1
            } else {
                at + capitals
            };
            humps.push(&identifier[at..end]);
            at = end;
            continue;
        }
        let rest = bytes[at + capitals..]
            .iter()
            .take_while(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            .count();
        if rest == 0 {
            at += 1;
            continue;
        }
        humps.push(&identifier[at..at + capitals + rest]);
        at += capitals + rest;
    }
    humps
}

/// Whether `word`, in lower case, ends as an `-ize` or `-yze` stem does:
/// a letter but `s`, then `iz` and one of [`IZ_ENDINGS`]; or `yz` and one
/// of [`YZ_ENDINGS`].
fn is_stem(word: &str) -> bool {
    let iz = IZ_ENDINGS.iter().any(|ending| {
        word.strip_suffix(ending)
            .and_then(|stem| stem.strip_suffix("iz"))
            .and_then(|before| before.chars().last())
            .is_some_and(|letter| letter != 's')
    });
    iz || YZ_ENDINGS.iter().any(|ending| {
        word.strip_suffix(ending)
            .is_some_and(|stem| stem.ends_with("yz"))
    })
}

/// Whether `word`, in lower case, is American: a stem of [`is_stem`] but
/// the [`ENGLISH`] words, or one of [`AMERICAN`].
fn is_american(word: &str) -> bool {
    (is_stem(word) && !ENGLISH.contains(&word)) || AMERICAN.contains(&word)
}

/// What `word`, in lower case, is that the rules refuse, if anything.
fn offence(word: &str) -> Option<&'static str> {
    if ABBREVIATIONS.contains(&word) {
        return Some("an abbreviation the glossary does not list");
    }
    is_american(word).then_some("an American spelling")
}

/// Whether the identifier at `at` of `stream` is one the rule reads: not
/// a lifetime's or a label's, not a macro's invoked, and not a method's
/// called on a value.
fn is_read(stream: &[Token<'_>], at: usize) -> bool {
    let before = at.checked_sub(1).and_then(|before| stream.get(before));
    let called = is_punct(before, '.')
        && matches!(stream.get(at + 1), Some(Token::Group(arguments)) if arguments.delimiter() == Delimiter::Parenthesis);
    !is_punct(before, '\'') && !is_invoked(stream, at + 1) && !called
}

/// Every identifier of `tokens`, a file's read flat, the rule reads: none
/// within an attribute.
fn identifiers(tokens: Stream<'_>) -> Vec<Ident<'_>> {
    let mut open = vec![tokens];
    let mut read = Vec::new();
    while let Some(stream) = open.pop() {
        let stream: Vec<Token<'_>> = stream.into_iter().collect();
        let mut at = 0;
        while at < stream.len() {
            if let Some((inner, _)) = attribute(&stream, at) {
                at += if inner { 3 } else { 2 };
                continue;
            }
            match &stream[at] {
                Token::Group(group) => open.push(group.stream()),
                Token::Ident(name) if is_read(&stream, at) => read.push(*name),
                _ => {}
            }
            at += 1;
        }
    }
    read
}

/// A row's words: each, whether it is matched exactly as written, and the
/// row it is.
#[derive(Debug)]
struct Run<'a> {
    /// The words, as the row writes them between underscores.
    words: Vec<&'a str>,
    /// Whether they are matched as written: the row has a capital.
    exact: bool,
    /// The row, as written before its tab.
    entry: &'a str,
}

impl<'a> Run<'a> {
    /// The run of `words`, which `entry` writes.
    fn new(words: &'a str, entry: &'a str) -> Self {
        Self {
            words: words.split('_').collect(),
            exact: words != words.to_lowercase(),
            entry,
        }
    }

    /// The places of `humps` the run covers, each from where it starts.
    fn covers(&self, humps: &[&str]) -> Vec<usize> {
        let length = self.words.len();
        (0..(humps.len() + 1).saturating_sub(length))
            .filter(|start| {
                humps[*start..start + length]
                    .iter()
                    .zip(&self.words)
                    .all(|(hump, word)| {
                        if self.exact {
                            hump == word
                        } else {
                            hump.eq_ignore_ascii_case(word)
                        }
                    })
            })
            .collect()
    }
}

/// The rows of the list, sorted: those of every file, those of one file
/// by its path, and the files the rule does not read.
#[derive(Debug, Default)]
struct Rows<'a> {
    /// The runs of every file.
    everywhere: Vec<Run<'a>>,
    /// The runs of one file, by its path.
    scoped: BTreeMap<&'a str, Vec<Run<'a>>>,
    /// The files not read.
    files: BTreeSet<&'a str>,
}

impl<'a> Rows<'a> {
    /// The rows `entries` write.
    fn new(entries: impl Iterator<Item = &'a str>) -> Self {
        let mut rows = Self::default();
        for entry in entries {
            if let Some((path, words)) = entry.split_once(':') {
                rows.scoped
                    .entry(path)
                    .or_default()
                    .push(Run::new(words, entry));
            } else if entry.contains('/') {
                rows.files.insert(entry);
            } else {
                rows.everywhere.push(Run::new(entry, entry));
            }
        }
        rows
    }

    /// The runs `path` is held to: every file's, a run of its own in place
    /// of one of every file's of the same words.
    fn of(&self, path: &str) -> Vec<&Run<'a>> {
        let own = self.scoped.get(path).map_or_default(Vec::as_slice);
        self.everywhere
            .iter()
            .filter(|run| !own.iter().any(|mine| mine.words == run.words))
            .chain(own)
            .collect()
    }
}

/// What the runs say of one identifier, as written ([`judgement`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Judgement<'a> {
    /// Every run that covers a word of it, by its row.
    used: Vec<&'a str>,
    /// Where a word of it no run covers is refused: what the finding says,
    /// and why the word is refused.
    refused: Option<(String, &'static str)>,
}

/// What `runs` say of the identifier `written`, as its tokens write it:
/// the runs that cover a word of it, used whether or not a word is
/// refused, and the first word no run covers that is refused, with why.
fn judgement<'a>(written: &str, runs: &[&Run<'a>]) -> Judgement<'a> {
    let name = written.strip_prefix("r#").unwrap_or(written);
    let humps = humps(name);
    let mut covered = BTreeSet::new();
    let mut used = Vec::new();
    for run in runs {
        for start in run.covers(&humps) {
            used.push(run.entry);
            covered.extend(start..start + run.words.len());
        }
    }
    let refused = humps
        .iter()
        .enumerate()
        .filter(|(index, _)| !covered.contains(index))
        .find_map(|(_, hump)| offence(&hump.to_lowercase()).map(|why| (*hump, why)))
        .map(|(hump, why)| (format!("names {name}, whose {hump} is {why}"), why));
    Judgement { used, refused }
}

/// Every place in `tree` that breaks the rule. An identifier's judgement
/// rests on its text and the runs its file is held to alone, so it is made
/// once a run for the files held to every file's runs, where most of the
/// identifiers stand, and anew in a file with runs of its own.
fn check(tree: &Tree) -> Vec<Finding> {
    let (listed, mut findings) = match LIST.rows(tree, ID) {
        Ok(listed) => listed,
        Err(absent) => return vec![absent],
    };
    findings.extend(unread(tree, ID));
    let rows = Rows::new(listed.iter().map(|row| row.entry.as_str()));
    let mut used = BTreeSet::new();
    // The judgements under every file's runs, by the identifier's text.
    let mut everywhere: HashMap<String, Judgement<'_>> = HashMap::new();
    for (path, bytes) in tree.under(SOURCES) {
        if !is_rust(path) {
            continue;
        }
        if rows.files.contains(path) {
            used.insert(path);
            continue;
        }
        let tokens = match lexed(path, bytes, ID) {
            Ok((_, tokens)) => tokens,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let runs = rows.of(path);
        let own = rows.scoped.contains_key(path);
        for identifier in identifiers(tokens.stream()) {
            let written = identifier.as_str();
            let judged = if own {
                judgement(written, &runs)
            } else if let Some(judged) = everywhere.get(written) {
                judged.clone()
            } else {
                let judged = judgement(written, &runs);
                everywhere.insert(written.to_owned(), judged.clone());
                judged
            };
            used.extend(judged.used);
            if let Some((said, _)) = judged.refused {
                let (line, column) = place(identifier.span());
                findings.push(Finding {
                    path: path.to_owned(),
                    line,
                    column,
                    rule: ID,
                    message: format!(
                        "{said}: write the word out, in British English; a name another API \
                         or a program fixes goes on {} with who fixes it",
                        LIST.path
                    ),
                });
            }
        }
    }
    findings.extend(
        listed
            .iter()
            .filter(|row| !used.contains(row.entry.as_str()))
            .map(|row| LIST.unused(row, ID)),
    );
    findings
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::{RULE, Rows, humps, identifiers, is_american, judgement, offence};

    /// Verifies: REQ-CI-47. Technique: state transition over the
    /// judgements a run keeps for the files held to every file's rows -- a
    /// file with a row of its own read after a file without one, and
    /// before it. Oracle: specification (a row scoped to a file covers its
    /// word in that file alone, `ci/foreign-words.tsv`'s form).
    #[test]
    fn a_file_s_own_row_covers_its_word_there_alone_whichever_file_is_read_first() {
        for name in [
            "a word the list covers in another file alone",
            "a word the list covers in a file alone, read before another",
        ] {
            let case = RULE
                .breakers
                .all()
                .iter()
                .find(|case| case.name == name)
                .expect("a breaker of the rule's");
            let found: Vec<String> = (RULE.check)(&case.tree())
                .into_iter()
                .filter(|finding| finding.message.contains("MSG_PEEK"))
                .map(|finding| finding.path)
                .collect();
            assert_eq!(found, ["crates/atomos-a/src/lib.rs"], "{name}");
        }
    }

    /// Verifies: REQ-CI-47. Technique: partition. Oracle: specification.
    /// An identifier's words, as the script's expression split it:
    /// `[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+`.
    #[test]
    fn an_identifier_is_split_where_its_case_and_its_underscores_join_words() {
        for (identifier, words) in [
            ("HTTPServer", &["HTTP", "Server"][..]),
            ("x86_64", &["x86", "64"]),
            ("MAX_MSG_LEN", &["MAX", "MSG", "LEN"]),
            ("colourScheme", &["colour", "Scheme"]),
            ("A1", &["A", "1"]),
            ("Ab1C", &["Ab1", "C"]),
            ("__", &[]),
            ("UTF8", &["UTF", "8"]),
            ("caf\u{e9}Bar", &["caf", "Bar"]),
        ] {
            assert_eq!(humps(identifier), words, "{identifier}");
        }
    }

    /// Verifies: REQ-CI-47. Technique: partition. Oracle: specification.
    /// Each kind of word the rules refuse, and the English words that end
    /// as a refused stem does.
    #[test]
    fn a_word_is_refused_as_an_abbreviation_or_an_american_spelling() {
        for word in ["idx", "msg", "buf", "cfg", "err", "img"] {
            assert_eq!(
                offence(word),
                Some("an abbreviation the glossary does not list"),
                "{word}"
            );
        }
        for word in [
            "normalize",
            "normalized",
            "organizations",
            "recognizable",
            "analyze",
            "paralyzing",
            "color",
            "gray",
            "enrollment",
            "1ize",
        ] {
            assert!(is_american(word), "{word}");
        }
        for word in [
            "size", "resize", "seize", "prizes", "capsize", "ize", "yz", "colour", "grey",
            "analyse", "index", "zed",
        ] {
            assert_eq!(offence(word), None, "{word}");
        }
    }

    /// The identifiers of `source` the rule reads, as written.
    fn read(source: &str) -> Vec<String> {
        let tokens = crate::flat::Tokens::lexed(source);
        let mut read: Vec<String> = identifiers(tokens.stream())
            .iter()
            .map(ToString::to_string)
            .collect();
        read.sort();
        read
    }

    /// Verifies: REQ-CI-47. Technique: partition. Oracle: specification.
    /// Attributes, inner and outer, a lifetime, a label, a macro invoked
    /// and a method called on a value are no identifier the rule reads; a
    /// comparison's left side, a field, a method called by its path and a
    /// macro's definition are.
    #[test]
    fn what_is_read_as_an_identifier_and_what_is_not() {
        assert_eq!(
            read(
                "#![doc = \"x\"] #[serde(rename = \"y\")] fn f<'a>() { 'outer: loop {} \
                 m!(a); b.c(); d != e; g.h; I::j(); }\nmacro_rules! k { () => {} }"
            ),
            [
                "I", "a", "b", "d", "e", "f", "fn", "g", "h", "j", "k", "loop"
            ]
        );
    }

    /// Verifies: REQ-CI-47. Technique: partition. Oracle: specification.
    /// A row covers its words in any case, or as written where it has a
    /// capital; a row of one file takes the place of every file's row of
    /// the same words there; a row is used where it covers a word, refused
    /// or not.
    #[test]
    fn a_row_covers_its_words_as_written_or_in_any_case_and_a_file_s_own_first() {
        let rows = Rows::new(
            [
                "Err",
                "qemu_img",
                "auth",
                "a.rs:auth",
                "a.rs:cfg",
                "crates/b.rs",
            ]
            .into_iter(),
        );
        let said = |identifier: &str, path: &str| {
            let judged = judgement(identifier, &rows.of(path));
            let used: BTreeSet<&str> = judged.used.into_iter().collect();
            (
                judged.refused.map(|(_, why)| why),
                used.into_iter().collect::<Vec<_>>(),
            )
        };
        assert_eq!(said("Err", "b.rs"), (None, vec!["Err"]));
        assert_eq!(
            said("map_err", "b.rs"),
            (Some("an abbreviation the glossary does not list"), vec![])
        );
        assert_eq!(said("QEMU_IMG_PATH", "b.rs"), (None, vec!["qemu_img"]));
        assert_eq!(
            said("AuthCfg", "a.rs"),
            (None, vec!["a.rs:auth", "a.rs:cfg"])
        );
        assert_eq!(said("auth", "b.rs"), (None, vec!["auth"]));
        assert_eq!(
            said("cfg", "b.rs"),
            (Some("an abbreviation the glossary does not list"), vec![])
        );
        assert!(rows.files.contains("crates/b.rs"));
    }

    /// Verifies: REQ-CI-47. Technique: partition. Oracle: specification.
    /// Each finding at its identifier's place, said as the script said it:
    /// the identifier, its first word no row covers, and why; a raw
    /// identifier by its word.
    #[test]
    fn a_finding_names_the_identifier_its_word_and_why_at_its_place() {
        let mut tree = crate::Tree::new();
        tree.insert("ci/foreign-words.tsv", "# None.\n");
        tree.insert(
            "crates/atomos-a/src/lib.rs",
            "fn f() {\n    let r#colored_idx = 0;\n}\n",
        );
        let found: Vec<(usize, usize, String)> = (RULE.check)(&tree)
            .into_iter()
            .map(|finding| (finding.line, finding.column, finding.message))
            .collect();
        assert_eq!(
            found,
            [(
                2,
                9,
                "names colored_idx, whose colored is an American spelling: write the word \
                 out, in British English; a name another API or a program fixes goes on \
                 ci/foreign-words.tsv with who fixes it"
                    .to_owned()
            )]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-47. Technique: property. Oracle: invariant.
        /// The words of any identifier are pieces of it, in order, apart,
        /// each of letters and digits alone.
        #[test]
        fn the_words_of_any_identifier_are_its_pieces_in_order(identifier in "[A-Za-z0-9_]{0,40}") {
            let mut from = 0;
            for hump in humps(&identifier) {
                let at = identifier[from..].find(hump).map(|at| at + from);
                prop_assert!(at.is_some(), "{} in {}", hump, identifier);
                from = at.unwrap_or_default() + hump.len();
                prop_assert!(!hump.is_empty() && hump.bytes().all(|byte| byte.is_ascii_alphanumeric()));
            }
        }
    }
}
