// SPDX-License-Identifier: Apache-2.0

//! glibc's converters: `gconv-modules` and the `gconv-modules.d/*.conf`
//! beside it in `<libdir>/gconv`, read as glibc 2.44 reads one
//! (`iconv/gconv_parseconfdir.h:read_conf_file`, `iconv/gconv_conf.c`).
//!
//! ```text
//! alias   UTF16//         UTF-16//
//! module  UTF-16//        INTERNAL        UTF-16          1
//! ```
//!
//! A line is an alias -- another name for a character set -- or a module:
//! the converter from one set to another, the file that holds it in the
//! directory the list is in (`.so` after it unless its name ends so), and
//! the cost of a conversion by it. From a `#` the rest of a line is a
//! comment. glibc opens a module first when a conversion needs it, and a
//! conversion it cannot open fails alone: every module is one the C
//! library bears the absence of.
//!
//! glibc passes by in silence what it cannot read and what a line before
//! has said; each such line is refused at its line here: a word other than
//! `alias` or `module` first, an alias without its set or a module without
//! its file, words after them, a cost that is no positive number, an alias
//! of a set a module converts from or a module from an alias's name, an
//! alias or a conversion a second time.

use std::collections::BTreeSet;

/// A list's aliases and modules, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Modules {
    /// Its aliases.
    pub aliases: Vec<Alias>,
    /// Its modules.
    pub modules: Vec<Module>,
}

/// Another name for a character set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alias {
    /// The line, from 1.
    pub line: usize,
    /// The name, in capitals as glibc keeps it.
    pub name: String,
    /// The set it names.
    pub set: String,
}

/// A converter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    /// The line, from 1.
    pub line: usize,
    /// The set it converts from, in capitals.
    pub from: String,
    /// The set it converts to, in capitals.
    pub to: String,
    /// The file that holds it, as written: a path, or a name in the list's
    /// directory, without the `.so` glibc adds.
    pub name: String,
    /// The cost of a conversion by it.
    pub cost: u32,
}

impl Module {
    /// The file glibc opens: [`Module::name`] with `.so` after it unless it
    /// ends so (`gconv_conf.c:306-311`).
    #[must_use]
    pub fn file(&self) -> String {
        if self.name.as_bytes().ends_with(b".so") {
            self.name.clone()
        } else {
            format!("{}.so", self.name)
        }
    }
}

atomos_error::error! {
    /// Why a text is no list glibc reads as it is written.
    #[error("line {line}: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error {
        /// The line, from 1.
        pub line: usize,
        /// What is wrong there.
        pub why: Refusal,
    }
}

atomos_error::error! {
    /// What is wrong with a line; glibc passes each by in silence.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// A first word other than `alias` or `module` (`gconv_parseconfdir.h:100-107`).
        #[error("{0:?} is neither alias nor module")]
        Keyword(String),
        /// An alias without the set it names (`gconv_conf.c:164-175`).
        #[error("an alias without the set it names")]
        NoSet,
        /// A module without the sets or the file (`gconv_conf.c:264-301`).
        #[error("a module without its sets and its file")]
        NoFile,
        /// Words after an alias's set or a module's cost.
        #[error("words after the line's last, {0:?}")]
        Trailing(String),
        /// A cost that is no number from 1 to 2147483647, which glibc makes 1
        /// (`gconv_conf.c:281-297`).
        #[error("the cost {0:?} is no number from 1")]
        Cost(String),
        /// An alias of a set a module converts from (`gconv_conf.c:126-129`).
        #[error("{0} is a set a module converts from")]
        AliasOfModule(String),
        /// A module from an alias's name (`gconv_conf.c:313-318`).
        #[error("{0} is an alias's name")]
        ModuleOfAlias(String),
        /// An alias a second time, of which glibc keeps the first
        /// (`gconv_conf.c:142-146`).
        #[error("the alias {0} a second time")]
        Twice(String),
        /// A conversion a second time, of which glibc keeps the cheaper
        /// (`gconv_conf.c:207-225`).
        #[error("the conversion from {from} to {to} a second time")]
        Conversion {
            /// From.
            from: String,
            /// To.
            to: String,
        },
        /// A NUL, after which glibc reads nothing of the line.
        #[error("a NUL, after which glibc reads nothing of the line")]
        Nul,
    }
}

/// A list, `text`.
///
/// # Errors
///
/// [`Error`]: the first line glibc passes by.
pub fn read(text: &str) -> Result<Modules, Error> {
    let mut out = Modules {
        aliases: Vec::new(),
        modules: Vec::new(),
    };
    let mut names = BTreeSet::new();
    let mut froms = BTreeSet::new();
    let mut conversions = BTreeSet::new();
    for (index, chunk) in text.split_inclusive('\n').enumerate() {
        let line = index + 1;
        let refused = |why| Error { line, why };
        if chunk.contains('\0') {
            return Err(refused(Refusal::Nul));
        }
        let kept = chunk.split('#').next().unwrap_or_default();
        let mut words = kept.split(space).filter(|word| !word.is_empty());
        let Some(keyword) = words.next() else {
            continue;
        };
        let capital = |word: &str| word.to_ascii_uppercase();
        match keyword {
            "alias" => {
                let (Some(name), Some(set)) = (words.next(), words.next()) else {
                    return Err(refused(Refusal::NoSet));
                };
                let (name, set) = (capital(name), capital(set));
                if froms.contains(&name) {
                    return Err(refused(Refusal::AliasOfModule(name)));
                }
                if !names.insert(name.clone()) {
                    return Err(refused(Refusal::Twice(name)));
                }
                out.aliases.push(Alias { line, name, set });
            }
            "module" => {
                let (Some(from), Some(to), Some(name)) = (words.next(), words.next(), words.next())
                else {
                    return Err(refused(Refusal::NoFile));
                };
                let cost = match words.next() {
                    None => 1,
                    Some(cost) => Some(cost)
                        .filter(|cost| cost.bytes().all(|byte| byte.is_ascii_digit()))
                        .and_then(|cost| cost.parse::<u32>().ok())
                        .filter(|cost| *cost >= 1 && i32::try_from(*cost).is_ok())
                        .ok_or_else(|| refused(Refusal::Cost(cost.to_owned())))?,
                };
                let (from, to) = (capital(from), capital(to));
                if names.contains(&from) {
                    return Err(refused(Refusal::ModuleOfAlias(from)));
                }
                if !conversions.insert((from.clone(), to.clone())) {
                    return Err(refused(Refusal::Conversion { from, to }));
                }
                froms.insert(from.clone());
                out.modules.push(Module {
                    line,
                    from,
                    to,
                    name: name.to_owned(),
                    cost,
                });
            }
            other => return Err(refused(Refusal::Keyword(other.to_owned()))),
        }
        if let Some(word) = words.next() {
            return Err(refused(Refusal::Trailing(word.to_owned())));
        }
    }
    Ok(out)
}

/// C's `isspace`.
fn space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r')
}

#[cfg(test)]
mod tests {
    use super::{Error, Refusal, read};

    /// glibc 2.44's lists, byte for byte (LGPL-2.1-or-later).
    const MODULES: &str = include_str!("../tests/fixtures/gconv/gconv-modules");
    const EXTRA: &str = include_str!("../tests/fixtures/gconv/gconv-modules-extra.conf");

    /// Verifies: REQ-IMAGE-331. Technique: partition. Oracle: specification
    /// and reference data. glibc 2.44's own two lists read whole, every
    /// alias and module of them -- 35 and 26, 831 and 524 --, with their
    /// sets in capitals, their files with `.so` after them and their
    /// costs; comments from a `#` anywhere, blanks of every kind between
    /// words, a last line without its newline. Held to: glibc 2.44's
    /// `gconv_parseconfdir.h:51-114`, `gconv_conf.c:151-350`.
    #[test]
    fn glibc_s_own_lists_read_whole() {
        let modules = read(MODULES).expect("gconv-modules");
        assert_eq!((modules.aliases.len(), modules.modules.len()), (35, 26));
        let extra = read(EXTRA).expect("gconv-modules-extra.conf");
        assert_eq!((extra.aliases.len(), extra.modules.len()), (831, 524));
        let utf16 = modules
            .modules
            .iter()
            .find(|module| module.from == "UTF-16//")
            .expect("UTF-16");
        assert_eq!(
            (utf16.to.as_str(), utf16.file(), utf16.cost),
            ("INTERNAL", "UTF-16.so".to_owned(), 1)
        );
        let shift = extra
            .modules
            .iter()
            .find(|module| module.from == "SHIFT_JISX0213//")
            .expect("written in small letters");
        assert_eq!(shift.name, "SHIFT_JISX0213");
        assert!(extra.modules.iter().any(|module| module.cost == 2));
        let small = read("alias\tlatin2//\x0bISO-8859-2// # a comment\r\nmodule a// b// /x/m.so 7")
            .expect("read");
        assert_eq!(
            (
                small.aliases[0].name.as_str(),
                small.aliases[0].set.as_str()
            ),
            ("LATIN2//", "ISO-8859-2//")
        );
        assert_eq!(
            (
                small.modules[0].line,
                small.modules[0].file(),
                small.modules[0].cost
            ),
            (2, "/x/m.so".to_owned(), 7)
        );
    }

    /// Verifies: REQ-IMAGE-331. Technique: partition, boundary. Oracle: specification.
    /// Every line glibc passes by is refused at its line, a minimal input
    /// each: the research's rows 2-9 and the words after a line's last; a
    /// cost of 2147483647 is read where 2147483648, 0, -3, `x` and `1x`
    /// are refused. Held to: `gconv_parseconfdir.h:100-107`,
    /// `gconv_conf.c:126-350`.
    #[test]
    fn every_line_glibc_passes_by_is_refused() {
        for (text, line, why) in [
            ("Alias A// B//", 1, Refusal::Keyword("Alias".to_owned())),
            ("\ninclude x", 2, Refusal::Keyword("include".to_owned())),
            ("alias A//", 1, Refusal::NoSet),
            ("alias A// B// C//", 1, Refusal::Trailing("C//".to_owned())),
            (
                "module X// INTERNAL m\nalias x// Y//",
                2,
                Refusal::AliasOfModule("X//".to_owned()),
            ),
            (
                "alias A// B//\nalias a// C//",
                2,
                Refusal::Twice("A//".to_owned()),
            ),
            ("module A// B//", 1, Refusal::NoFile),
            (
                "alias A// B//\nmodule A// INTERNAL m",
                2,
                Refusal::ModuleOfAlias("A//".to_owned()),
            ),
            (
                "module A// B// m 1\nmodule a// b// n 2",
                2,
                Refusal::Conversion {
                    from: "A//".to_owned(),
                    to: "B//".to_owned(),
                },
            ),
            ("module A// B// m 0", 1, Refusal::Cost("0".to_owned())),
            ("module A// B// m -3", 1, Refusal::Cost("-3".to_owned())),
            ("module A// B// m x", 1, Refusal::Cost("x".to_owned())),
            ("module A// B// m 1x", 1, Refusal::Cost("1x".to_owned())),
            ("module A// B// m +1", 1, Refusal::Cost("+1".to_owned())),
            (
                "module A// B// m 2147483648",
                1,
                Refusal::Cost("2147483648".to_owned()),
            ),
            ("module A// B// m 1 2", 1, Refusal::Trailing("2".to_owned())),
            ("module A// B// m\0", 1, Refusal::Nul),
        ] {
            assert_eq!(read(text), Err(Error { line, why }), "{text:?}");
        }
        assert_eq!(
            read("module A// B// m 2147483647").map(|modules| modules.modules[0].cost),
            Ok(2_147_483_647)
        );
    }
}
