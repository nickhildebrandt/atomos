// SPDX-License-Identifier: Apache-2.0

//! The strings a Go build's link sets, held to the programs it made: each
//! `-X importpath.name=value` a recipe asks names a variable of one of
//! them.
//!
//! Go's linker sets the string variable an `-X` names, and ignores one
//! that names no variable of the program without a word (`go doc
//! cmd/link`: "This is only effective if the variable is declared in the
//! source code"). Go's record of the build ([`crate::effective::Format::Go`])
//! holds `-ldflags` as the go command was given it, so it shows every
//! `-X`, whether or not it named anything: k3s's own build gives every
//! program it makes the strings of all of them, and eight of the
//! twenty-five name no variable of k3s's main program (measured,
//! docs/build/recipes.md, "Go, and k3s"). So the plan captures what
//! `go tool nm` prints of each program and holds every `-X` to it
//! ([`set`]): the variable it names is a data symbol of one of the
//! programs, or the build fails naming the string.
//!
//! `go tool nm` prints a symbol a line (`cmd/nm`): its address in
//! hexadecimal, eight wide -- eight spaces where the symbol is undefined
//! -- then its kind, one letter (`?` where its section says none, `_` for
//! a local one of no section), then its name, which may hold spaces. A
//! variable the link set is data, `D` (`d` where it is the package's own
//! and not exported to the link). Its name is the linker's: the import
//! path escaped as `cmd/internal/objabi.PathToPrefix` escapes it -- a dot
//! of its last element, `%`, `"`, a space, a control byte and any byte
//! above ASCII as `%xx` (`gopkg.in/yaml%2ev3`) -- then a dot and the
//! variable's name, which is how the hold looks each string's variable
//! up ([`linked`]).

use std::collections::BTreeSet;
use std::fmt;

use super::effective::Requested;
use super::system::{Build, Toggle};

/// The data symbols of a program: the variables a link can set, by name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Symbols {
    /// The name of each data symbol.
    pub data: BTreeSet<String>,
}

atomos_error::error! {
    /// Why a symbol table is not one: its line, counting from one, and what
    /// is wrong there.
    #[error("go tool nm's symbols, line {line}: {what}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unread {
        /// The line.
        pub line: usize,
        /// What is wrong there.
        pub what: &'static str,
    }
}

/// The kind `go tool nm` gives a symbol that is data the program holds.
const DATA: [char; 2] = ['D', 'd'];

/// The width `go tool nm` gives a symbol's address, at least.
const ADDRESS: usize = 8;

/// What `go tool nm` prints in an undefined symbol's address.
const UNDEFINED: &str = "        ";

/// `text`, what `go tool nm` prints of one program, read.
///
/// # Errors
///
/// [`Unread`], at the first line that is not a symbol's.
pub fn read(text: &str) -> Result<Symbols, Unread> {
    const FORM: &str = "a symbol's line is its address, its kind and its name, one space apart";
    const PLACE: &str = "a symbol's address is lowercase hexadecimal, eight wide or wider, and \
                         absent where it is undefined (U) alone";
    let mut symbols = Symbols::default();
    for (at, line) in text.lines().enumerate() {
        let refused = |what| Unread { line: at + 1, what };
        let (address, rest) = if let Some(rest) = line.strip_prefix(UNDEFINED) {
            ("", rest)
        } else {
            let digits = line.trim_start_matches(' ');
            let padding = line.len() - digits.len();
            let address = digits.split(' ').next().unwrap_or_default();
            let wide = padding + address.len();
            if address.is_empty() || wide < ADDRESS || (padding > 0 && wide != ADDRESS) {
                return Err(refused(PLACE));
            }
            (address, digits.get(address.len()..).unwrap_or_default())
        };
        let (kind, name) = rest
            .strip_prefix(' ')
            .and_then(|rest| {
                let mut letters = rest.chars();
                let kind = letters.next()?;
                letters.as_str().strip_prefix(' ').map(|name| (kind, name))
            })
            .ok_or_else(|| refused(FORM))?;
        if !kind.is_ascii_alphabetic() && kind != '_' && kind != '?' {
            return Err(refused("a symbol's kind is one letter, ? or _"));
        }
        if address.is_empty() != (kind == 'U')
            || !address
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(refused(PLACE));
        }
        if DATA.contains(&kind) {
            symbols.data.insert(name.to_owned());
        }
    }
    Ok(symbols)
}

atomos_error::error! {
    /// Why the strings a Go build's link sets are not held.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// A symbol table that is not one.
        #[error("a program's symbols cannot be read")]
        Unread(#[from] Unread),
        /// Strings the link set to no variable of any program.
        #[error(
            "the link set no variable of these strings, which name none of the programs' -- {}: \
             the release's variables are named as its own build names them, and a string of none \
             is no switch", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
        )]
        Unset(Vec<Unset>),
    }
}

/// A string the link was asked to set that names no variable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unset {
    /// The variable it names, `importpath.name`.
    pub name: String,
}

impl fmt::Display for Unset {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "-X {}", self.name)
    }
}

/// The symbols `tables` of each program a Go build `build` made, read,
/// and every string its link sets held to them ([`held`]). A build of
/// another kind sets none.
///
/// # Errors
///
/// [`Refused`]: a table that is not one, or each string that names no
/// variable of any program.
pub fn set(build: &Build, tables: &[&str]) -> Result<(), Refused> {
    let names = build
        .switches()
        .iter()
        .filter_map(|switch| match switch.toggle() {
            Toggle::Set(name, _) if matches!(build, Build::Go(_)) => Some(name.as_str()),
            _ => None,
        });
    held(names, tables)
}

/// The strings a Go build's link is asked to set, each `importpath.name`,
/// of the entries `asked` its record is held to: the variable of each
/// entry of a `-X` ([`crate::effective::Requested::all`]), as a plan's hold
/// step carries them ([`crate::plan::Step::Hold`]). A build of another kind
/// asks none.
pub fn strings(asked: &[Requested]) -> impl Iterator<Item = &str> {
    asked
        .iter()
        .filter_map(|entry| entry.key.strip_prefix("-X "))
}

/// The symbols `tables` of each program a Go build made, read, and every
/// string of `names`, `importpath.name`, held to them: each names a data
/// symbol of one program.
///
/// # Errors
///
/// [`Refused`]: a table that is not one, or each string that names no
/// variable of any program.
pub fn held<'a>(names: impl IntoIterator<Item = &'a str>, tables: &[&str]) -> Result<(), Refused> {
    let read: Vec<Symbols> = tables
        .iter()
        .map(|table| read(table))
        .collect::<Result<_, _>>()?;
    let unset: Vec<Unset> = names
        .into_iter()
        .filter(|name| {
            let symbol = linked(name);
            !read.iter().any(|symbols| symbols.data.contains(&symbol))
        })
        .map(|name| Unset {
            name: name.to_owned(),
        })
        .collect();
    if unset.is_empty() {
        Ok(())
    } else {
        Err(Refused::Unset(unset))
    }
}

/// The name the linker gives the variable `name`, `importpath.name`
/// (`cmd/link`'s `-X`: the import path up to the last dot, escaped by
/// `objabi.PathToPrefix`, then the dot and the name).
#[must_use]
pub fn linked(name: &str) -> String {
    let Some((path, variable)) = name.rsplit_once('.') else {
        return name.to_owned();
    };
    let last = path.rfind('/').map_or(0, |slash| slash + 1);
    let mut symbol = String::with_capacity(name.len());
    for (at, byte) in path.bytes().enumerate() {
        if byte <= b' '
            || (byte == b'.' && at >= last)
            || byte == b'%'
            || byte == b'"'
            || byte >= 0x7F
        {
            symbol.push('%');
            symbol.push_str(&atomos_hexadecimal::encode([byte]));
        } else {
            symbol.push(char::from(byte));
        }
    }
    symbol.push('.');
    symbol.push_str(variable);
    symbol
}

#[cfg(test)]
mod tests {
    use super::{Refused, Unset, held, linked, read, set, strings};
    use crate::system::Build;

    fn build(text: &str) -> Build {
        atomos_yaml::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Requirement: a program's symbols are read as `go tool nm` prints
    /// them -- an address eight wide or wider, eight spaces for an
    /// undefined symbol, a kind, a name that may hold spaces or be empty --
    /// and its data symbols kept (brief k3srecipe, item 2). Technique:
    /// equivalence partitioning of the line's forms. Oracle: `cmd/nm`'s
    /// `%8x %c %s`.
    #[test]
    fn a_program_s_symbols_are_read_as_go_tool_nm_prints_them() {
        let table = "       0 _ \n bc77810 r $f32.33800000\n132afa60 D main.Version\n\
                     12fb4000 d runtime.data\n1000000000 D main.Far\n\
                     12fb8278 B main.Unset\n  401000 T main.main\n         U malloc\n\
                     12fb8280 D type:struct { F int }\n";
        let symbols = read(table).expect("a table");
        assert_eq!(
            symbols.data.iter().map(String::as_str).collect::<Vec<_>>(),
            [
                "main.Far",
                "main.Version",
                "runtime.data",
                "type:struct { F int }"
            ]
        );
        assert_eq!(read("").expect("no symbol").data.len(), 0);
        assert_eq!(
            read("       0 ? a\n")
                .expect("a kind of no section")
                .data
                .len(),
            0
        );
        for (text, line, says) in [
            ("1000 D a\n", 1, "eight wide"),
            ("  12345 D a\n", 1, "eight wide"),
            ("\n", 1, "eight wide"),
            ("       0 D\n", 1, "one space apart"),
            ("       0 Da\n", 1, "one space apart"),
            ("       0 1 a\n", 1, "one letter"),
            ("       0 * a\n", 1, "one letter"),
            ("       0 U a\n", 1, "undefined (U) alone"),
            ("         D a\n", 1, "undefined (U) alone"),
            ("     12g D a\n", 1, "lowercase hexadecimal"),
            ("     12F D a\n", 1, "lowercase hexadecimal"),
            ("       0 D a\nab\n", 2, "eight wide"),
        ] {
            let refused = read(text).expect_err(text);
            assert_eq!(refused.line, line, "{text:?}");
            assert!(
                atomos_error::said(&refused).contains(says),
                "{text:?}: {}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Requirement: a string's variable is looked up by the name the
    /// linker gives it, its import path escaped -- a dot of the last
    /// element, `%`, `"`, a space, a control byte and a byte above ASCII as
    /// `%xx` -- so that a string the link set is not refused (second
    /// self-review, finding 3). Technique: equivalence partitioning of the
    /// bytes escaped. Oracle: `cmd/internal/objabi.PathToPrefix`, and
    /// k3s's own symbols (`gopkg.in/yaml%2ev3.(*Node).Decode`, measured).
    #[test]
    fn a_variable_is_looked_up_by_the_name_the_linker_gives_it() {
        for (name, symbol) in [
            ("main.A", "main.A"),
            ("gopkg.in/yaml.v3.X", "gopkg.in/yaml%2ev3.X"),
            ("a.b/c.d.e.V", "a.b/c%2ed%2ee.V"),
            ("a/b%c.V", "a/b%25c.V"),
            ("a/\"b\".V", "a/%22b%22.V"),
            ("a/b\u{7f}.V", "a/b%7f.V"),
            ("a/\u{e9}.V", "a/%c3%a9.V"),
            ("V", "V"),
        ] {
            assert_eq!(linked(name), symbol, "{name}");
        }
    }

    /// Requirement: every string a Go build's link sets names a data
    /// symbol of one of its programs, or the build is refused naming each
    /// that names none; a build of another kind sets none (brief
    /// k3srecipe, item 2; CONTRIBUTING: no switch the build ignores
    /// passes). Technique: equivalence partitioning -- a variable of the
    /// first program, of the second, of none, one not set. Oracle:
    /// `cmd/link`'s `-X`, which sets a variable the program declares and
    /// ignores any other.
    #[test]
    fn every_string_the_link_sets_names_a_variable_of_a_program() {
        let go = build(
            "go:\n  programs:\n    - package: ./a\n      name: a\n      verified_in: [m:1]\n  \
             switches:\n    - disable: cgo\n      verified_in: [m:2]\n      reason: {row: M24.74}\n\
             \x20   - set: main.A\n      value: x\n      verified_in: [m:3]\n      reason: {row: M24.74}\n\
             \x20   - set: main.B\n      value: y\n      verified_in: [m:4]\n      reason: {row: M24.74}\n",
        );
        let first = "00401000 D main.A\n00401008 B main.B\n";
        let second = "00401000 D main.B\n";
        assert_eq!(set(&go, &[first, second]), Ok(()));
        assert_eq!(
            set(&go, &[first]),
            Err(Refused::Unset(vec![Unset {
                name: "main.B".to_owned()
            }]))
        );
        let said = atomos_error::said(&set(&go, &[]).expect_err("none set"));
        assert!(said.contains("-X main.A; -X main.B"), "{said}");
        assert!(matches!(
            set(&go, &["x\n"]),
            Err(Refused::Unread(super::Unread { line: 1, .. }))
        ));
        // Held alike from the entries a plan's hold step carries: the
        // strings of its `-X` entries, and no other entry's.
        let asked = crate::effective::Requested::all(&go, &crate::LAYOUT);
        assert_eq!(strings(&asked).collect::<Vec<_>>(), ["main.A", "main.B"]);
        assert_eq!(held(strings(&asked), &[first, second]), Ok(()));
        assert_eq!(
            held(strings(&asked), &[first]),
            Err(Refused::Unset(vec![Unset {
                name: "main.B".to_owned()
            }]))
        );
        let cargo = build(
            "cargo:\n  directory: a\n  switches:\n    - enable: gz\n      \
             verified_in: [m:1]\n      reason: {row: M24.18}\n",
        );
        assert_eq!(set(&cargo, &[]), Ok(()));
    }
}
