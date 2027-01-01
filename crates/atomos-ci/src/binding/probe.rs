// SPDX-License-Identifier: Apache-2.0

//! A binding's header probe (decision 0422 section 7.2): what a binding
//! writes by hand -- a macro or a `static inline` function bindgen cannot
//! declare, a constant it cannot read, a structure's layout -- held to the
//! headers it is generated from by the C compiler, which reads them as the
//! library's own build does.
//!
//! A crate's `probe.list`, beside its `bindings.list`, names each hand item
//! a line, in one of three forms, words apart:
//!
//! - `layout <C type> <Rust type> [<field>...]`: the type's size and
//!   alignment, and each field's offset (a field of a field written
//!   `a.b`, as `offsetof` and `offset_of!` both take it);
//! - `const <C name> <Rust path>`: the constant's value;
//! - `call <C name> <Rust path> <arguments>...`: the macro's or function's
//!   result over each argument list, its integer literals apart by commas
//!   and none apart by a space -- `0x80000016` or `1,2` --, the same list
//!   on each side.
//!
//! A C type is a name, or a tag written `struct:<tag>`, `union:<tag>` or
//! `enum:<tag>`, since the list's words are apart by spaces; a Rust path is
//! below the crate's `raw` module, whose child the probe is, so that what
//! `raw` keeps private is reached. A literal is a decimal or a hexadecimal
//! integer, with a minus before it where negative: one text C and Rust
//! read alike, each as the parameter it is handed to. Comments and blank
//! lines are skipped; an item named twice, a word of no form, an arity
//! that changes within a line, and a name the headers do not define are
//! refused, each at its line.
//!
//! From the list, the generator -- `cargo xtask build binding`, beside the
//! binding's `ffi.rs` -- writes `src/raw/probe.rs` ([`PROBE`]): one test,
//! under `#[cfg(test)] mod tests` as every file's are (C-TESTCODE-2), that
//! holds the C program as text, the arguments clang reads the headers with
//! and the line each item is defined at, and says the same items from the
//! Rust side (`size_of`, `align_of`, `offset_of!`, the constant, the call);
//! `atomos_testkit::probe` compiles the program with LLVM 19's clang at the
//! test's run, runs it and holds the two sides line by line, a difference
//! naming the item, both values and the header's line. The program includes
//! what the crate's `bindings.h` includes, read with the binding's
//! arguments ([`super::generator::arguments`]): the headers of the release
//! atomos ships -- a sysroot's component, by the placeholder the test reads
//! the sysroot from, or until then the package the binding is generated
//! from.
//!
//! Why so: the probe is generated, not written, because the list is what
//! changes and the program and the test follow from it; it is checked in
//! and held byte for byte by the `deps` stage as the binding is, because a
//! test compiled from a build script would be code the build makes in the
//! shadow (§6a); and its C is compiled at the test's run, by the test kit,
//! because no C is shipped and none is built for a binding -- the probe is
//! a test's oracle (CONTRIBUTING §3). The places come from the index and
//! the macro definitions the generator already reads, so that no header
//! parser of atomos's own stands beside clang. A value is printed in C
//! through `_Generic`, signed or unsigned as its type is, so that each item
//! is evaluated once and printed as Rust's `Display` prints it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::annotation::{Directories, Unannotated, identifier};
use super::generator::{SYSROOT, arguments};
use super::{Binding, Headers};

/// The list of a crate's hand items, under the crate.
pub const LIST: &str = "probe.list";

/// The generated probe, under the crate.
pub const PROBE: &str = "src/raw/probe.rs";

/// The headers a binding reads, under the crate.
const HEADERS: &str = "bindings.h";

atomos_error::error! {
    /// Why a probe could not be generated.
    #[derive(Debug)]
    pub enum Error {
        /// A line of the list is not of a form.
        #[error("probe.list, line {line}: {why}")]
        Malformed {
            /// The line, counted from one.
            line: usize,
            /// What it lacks or holds.
            why: String,
        },
        /// An item the headers do not define.
        #[error(
            "probe.list, line {line}: {name} is defined by none of the headers bindings.h \
             includes, as clang's index and macro definitions say"
        )]
        Undefined {
            /// The line, counted from one.
            line: usize,
            /// The C name.
            name: String,
        },
        /// A header the binding's directories do not hold.
        #[error(transparent)]
        Outside(#[from] Unannotated),
        /// An input of the crate's could not be read.
        #[error("{path} could not be read")]
        Unread {
            /// The file.
            path: String,
            /// Why.
            #[source]
            source: std::io::Error,
        },
    }
}

/// What a line of the list says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A type's size and alignment, and each field's offset.
    Layout {
        /// The fields, in the list's order.
        fields: Vec<String>,
    },
    /// A constant's value.
    Const,
    /// A macro's or function's result over each argument list.
    Call {
        /// The argument lists, each its literals.
        arguments: Vec<Vec<String>>,
    },
}

/// An item of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Its line, counted from one.
    pub line: usize,
    /// What is probed of it.
    pub kind: Kind,
    /// Its C name, a tag as `struct:<tag>`.
    pub c: String,
    /// Its Rust path below the crate's `raw` module.
    pub rust: String,
}

impl Item {
    /// Its C name as C writes it: `struct x` of `struct:x`.
    fn c_written(&self) -> String {
        self.c.replacen(':', " ", 1)
    }

    /// The name the headers define it by: the tag of `struct:x`.
    fn defined_as(&self) -> &str {
        self.c
            .split_once(':')
            .map_or(self.c.as_str(), |(_, tag)| tag)
    }

    /// Its lines, each a key the two sides say and the C expression and the
    /// Rust expression of its value.
    fn lines(&self) -> Vec<(String, String, String)> {
        let (c, rust) = (self.c_written(), format!("crate::raw::{}", self.rust));
        match &self.kind {
            Kind::Layout { fields } => [
                (
                    format!("layout {} size", self.c),
                    format!("sizeof({c})"),
                    format!("::core::mem::size_of::<{rust}>()"),
                ),
                (
                    format!("layout {} align", self.c),
                    format!("_Alignof({c})"),
                    format!("::core::mem::align_of::<{rust}>()"),
                ),
            ]
            .into_iter()
            .chain(fields.iter().map(|field| {
                (
                    format!("layout {} offset {field}", self.c),
                    format!("offsetof({c}, {field})"),
                    format!("::core::mem::offset_of!({rust}, {field})"),
                )
            }))
            .collect(),
            Kind::Const => vec![(format!("const {} value", self.c), c, rust)],
            Kind::Call { arguments } => arguments
                .iter()
                .map(|given| {
                    let c_list = given.join(",");
                    let rust_list = given
                        .iter()
                        .map(|literal| grouped(literal))
                        .collect::<Vec<_>>()
                        .join(", ");
                    (
                        format!("call {}({c_list}) value", self.c),
                        format!("{c}({})", given.join(", ")),
                        format!("{rust}({rust_list})"),
                    )
                })
                .collect(),
        }
    }
}

/// Whether `word` is a C type the list takes: a name, or a tag after
/// `struct:`, `union:` or `enum:`.
fn is_c_type(word: &str) -> bool {
    let name = ["struct:", "union:", "enum:"]
        .iter()
        .find_map(|prefix| word.strip_prefix(prefix))
        .unwrap_or(word);
    is_name(name)
}

/// Whether `word` is a C or Rust identifier.
fn is_name(word: &str) -> bool {
    !word.is_empty() && identifier(word) == word && !word.starts_with(|c: char| c.is_ascii_digit())
}

/// Whether `word` is a Rust path: names apart by `::`.
fn is_path(word: &str) -> bool {
    word.split("::").all(is_name)
}

/// Whether `word` is a field: names apart by `.`.
fn is_field(word: &str) -> bool {
    word.split('.').all(is_name)
}

/// Whether `word` is an integer literal C and Rust read alike.
fn is_literal(word: &str) -> bool {
    let digits = word.strip_prefix('-').unwrap_or(word);
    match digits.strip_prefix("0x") {
        Some(hexadecimal) => {
            !hexadecimal.is_empty() && hexadecimal.chars().all(|c| c.is_ascii_hexdigit())
        }
        None => !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()),
    }
}

/// The items of `list`, a crate's `probe.list`, in its order.
///
/// # Errors
///
/// [`Error::Malformed`], for the first line of no form, or an item named
/// twice.
pub fn items(list: &str) -> Result<Vec<Item>, Error> {
    let mut items: Vec<Item> = Vec::new();
    let mut keys = BTreeSet::new();
    for (number, text) in list.lines().enumerate() {
        let line = number + 1;
        let text = text.trim();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let malformed = |why: &str| Error::Malformed {
            line,
            why: why.to_owned(),
        };
        let words: Vec<&str> = text.split_whitespace().collect();
        let (Some(&form), Some(&c), Some(&rust)) = (words.first(), words.get(1), words.get(2))
        else {
            return Err(malformed(
                "a line is a form, a C name and a Rust path, and what the form takes after them",
            ));
        };
        if !is_path(rust) {
            return Err(malformed(&format!("{rust} is no Rust path")));
        }
        let after = &words[3..];
        let kind = match form {
            "layout" if is_c_type(c) => {
                if let Some(field) = after.iter().find(|field| !is_field(field)) {
                    return Err(malformed(&format!("{field} is no field")));
                }
                Kind::Layout {
                    fields: after.iter().map(|field| (*field).to_owned()).collect(),
                }
            }
            "const" | "call" if !is_name(c) => {
                return Err(malformed(&format!("{c} is no C name")));
            }
            "const" if after.is_empty() => Kind::Const,
            "const" => return Err(malformed("a constant takes nothing after its Rust path")),
            "call" => {
                let arguments: Vec<Vec<String>> = after
                    .iter()
                    .map(|given| given.split(',').map(str::to_owned).collect())
                    .collect();
                if arguments.is_empty() {
                    return Err(malformed("a call takes one argument list at least"));
                }
                if let Some(literal) = arguments.iter().flatten().find(|word| !is_literal(word)) {
                    return Err(malformed(&format!(
                        "{literal} is no integer literal C and Rust read alike"
                    )));
                }
                if arguments
                    .iter()
                    .any(|given| given.len() != arguments[0].len())
                {
                    return Err(malformed(
                        "each argument list of a call has as many literals",
                    ));
                }
                Kind::Call { arguments }
            }
            "layout" => return Err(malformed(&format!("{c} is no C type"))),
            other => {
                return Err(malformed(&format!(
                    "{other} is no form: layout, const or call"
                )));
            }
        };
        let item = Item {
            line,
            kind,
            c: c.to_owned(),
            rust: rust.to_owned(),
        };
        for (key, _, _) in item.lines() {
            if !keys.insert(key.clone()) {
                return Err(malformed(&format!("{key} is probed twice")));
            }
        }
        items.push(item);
    }
    Ok(items)
}

/// Each name `index` -- `c-index-test -index-file`'s output -- declares,
/// with its header and line: a definition before a mere declaration, and
/// the first of each otherwise.
fn declared(index: &str) -> BTreeMap<String, (String, usize)> {
    let mut found: BTreeMap<String, (String, usize, bool)> = BTreeMap::new();
    for line in index.lines() {
        let Some(rest) = line.strip_prefix("[indexDeclaration]:") else {
            continue;
        };
        let parts: BTreeMap<&str, &str> = rest
            .split(" | ")
            .filter_map(|part| part.trim().split_once(": "))
            .collect();
        let (Some(name), Some(location)) = (parts.get("name"), parts.get("loc")) else {
            continue;
        };
        let mut pieces = location.rsplitn(3, ':');
        let (Some(_column), Some(number), Some(path)) =
            (pieces.next(), pieces.next(), pieces.next())
        else {
            continue;
        };
        let Ok(number) = number.parse::<usize>() else {
            continue;
        };
        let definition = parts.get("isDef") == Some(&"1");
        let known = found.get(*name).map(|(_, _, defined)| *defined);
        if known.is_none() || (definition && known == Some(false)) {
            found.insert((*name).to_owned(), (path.to_owned(), number, definition));
        }
    }
    found
        .into_iter()
        .map(|(name, (path, number, _))| (name, (path, number)))
        .collect()
}

/// Each macro `defines` -- `clang -E -dD`'s output -- defines, with its
/// header and line as the line markers before it count them: the last
/// definition of each.
fn defined(defines: &str) -> BTreeMap<String, (String, usize)> {
    let mut found = BTreeMap::new();
    let mut at: Option<(&str, usize)> = None;
    for line in defines.lines() {
        if let Some(rest) = line.strip_prefix("# ")
            && let Some((number, quoted)) = rest.split_once(" \"")
            && let Ok(number) = number.parse::<usize>()
            && let Some((path, _)) = quoted.split_once('"')
        {
            at = Some((path, number));
            continue;
        }
        if let Some((path, number)) = at {
            if let Some(name) = line.strip_prefix("#define ").map(identifier)
                && !name.is_empty()
                && path.starts_with('/')
            {
                found.insert(name.to_owned(), (path.to_owned(), number));
            }
            at = Some((path, number + 1));
        }
    }
    found
}

/// A binding's probe, as the generator writes it: the C program, clang's
/// arguments, each item's place, and each line's Rust expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// The C program.
    pub c: String,
    /// clang's arguments for the headers, a sysroot's by its placeholder.
    pub arguments: Vec<String>,
    /// Each item's C name and its header's line: `<openssl/err.h>:220`.
    pub places: Vec<(String, String)>,
    /// Each line's key and Rust expression.
    pub rust: Vec<(String, String)>,
}

/// `binding`'s probe of the items of `list`, over `included` -- the text
/// of its `bindings.h` -- with `index` and `defines` saying where the
/// headers under `headers` define each.
///
/// # Errors
///
/// [`Error`], for a line of no form, a name the headers do not define, or
/// a header outside the binding's directories.
pub fn probe(
    binding: &Binding,
    headers: &Headers,
    list: &str,
    included: &str,
    index: &str,
    defines: &str,
) -> Result<Probe, Error> {
    let items = items(list)?;
    let (declarations, macros) = (declared(index), defined(defines));
    let directories = Directories::of(binding, &headers.root);
    let mut places = Vec::new();
    for item in &items {
        let name = item.defined_as();
        let (path, number) = macros
            .get(name)
            .or_else(|| declarations.get(name))
            .ok_or_else(|| Error::Undefined {
                line: item.line,
                name: item.c.clone(),
            })?;
        places.push((
            item.c.clone(),
            format!("{}:{number}", directories.include(path)?),
        ));
    }
    let lines: Vec<(String, String, String)> = items.iter().flat_map(Item::lines).collect();
    let mut c = vec![
        format!(
            "/* The header probe of {}'s binding (decision 0422 section 7.2),",
            binding.library
        ),
        format!(
            " * written by `cargo xtask build binding {}` from probe.list. */",
            binding.name()
        ),
        "#include <stddef.h>".to_owned(),
        "#include <stdio.h>".to_owned(),
    ];
    c.extend(included.lines().map(str::to_owned));
    c.extend([
        String::new(),
        "static void probe_signed(const char *key, long long value) {".to_owned(),
        "  printf(\"%s %lld\\n\", key, value);".to_owned(),
        "}".to_owned(),
        "static void probe_unsigned(const char *key, unsigned long long value) {".to_owned(),
        "  printf(\"%s %llu\\n\", key, value);".to_owned(),
        "}".to_owned(),
        "#define PROBE(key, value) _Generic((value), _Bool: probe_unsigned, \\".to_owned(),
        "  unsigned char: probe_unsigned, unsigned short: probe_unsigned, \\".to_owned(),
        "  unsigned int: probe_unsigned, unsigned long: probe_unsigned, \\".to_owned(),
        "  unsigned long long: probe_unsigned, default: probe_signed)(key, value)".to_owned(),
        String::new(),
        "int main(void) {".to_owned(),
    ]);
    c.extend(
        lines
            .iter()
            .map(|(key, expression, _)| format!("  PROBE(\"{key}\", {expression});")),
    );
    c.extend(["  return 0;".to_owned(), "}".to_owned(), String::new()]);
    Ok(Probe {
        c: c.join("\n"),
        arguments: arguments(binding, SYSROOT),
        places,
        rust: lines
            .into_iter()
            .map(|(key, _, rust)| (key, rust))
            .collect(),
    })
}

impl Probe {
    /// The file `src/raw/probe.rs` of `binding`'s probe, its headers said
    /// as `over`, its header saying `licence`, the crate's
    /// ([`super::generator::offered`]), before rustfmt: the C program in a raw string of as few
    /// `#` as end it nowhere inside, and each Rust value a function of no
    /// argument in a constant's slice, so that the test stays short however
    /// long the list grows.
    #[must_use]
    pub fn written(&self, binding: &Binding, over: &str, licence: &str) -> String {
        let hashes = "#".repeat(
            (1..=self.c.len() + 1)
                .find(|count| !self.c.contains(&format!("\"{}", "#".repeat(*count))))
                .unwrap_or(1),
        );
        let arguments = listed(
            self.arguments
                .iter()
                .map(|argument| format!("{argument:?}")),
        );
        let places = listed(
            self.places
                .iter()
                .map(|(name, place)| format!("({name:?}, {place:?})")),
        );
        let rust = listed(
            self.rust
                .iter()
                .map(|(key, expression)| format!("({key:?}, || {expression}.to_string())")),
        );
        // The origin CONTRIBUTING section 5d rule 47 asks each file of an
        // adopted crate to state first: a probe generated from the crate's
        // own list is atomos's own.
        format!(
            "// SPDX-License-Identifier: {licence}\n\
             // @generated by `cargo xtask build binding {name}` (atomos-ci's binding) from\n\
             // probe.list, over {over}: do not edit; change probe.list and run it\n\
             // (decision 0422 section 7.2).\n\
             \n\
             //! atomos's own.\n\
             //!\n\
             //! The header probe of what {library}'s binding writes by hand: each\n\
             //! item of `probe.list`, said by a C program over the headers the binding\n\
             //! is generated from and by the Rust side, held line by line by\n\
             //! `atomos_testkit::probe`.\n\
             \n\
             #[cfg(test)]\n\
             mod tests {{\n\
             \x20   use atomos_testkit::probe::{{Probe, held}};\n\
             \n\
             \x20   /// The C side: a line `<item> <value>` for each item.\n\
             \x20   const C: &str = r{hashes}\"{c}\"{hashes};\n\
             \n\
             \x20   /// clang's arguments for the headers.\n\
             \x20   const ARGUMENTS: &[&str] = &[\n{arguments}    ];\n\
             \n\
             \x20   /// Where the headers define each item.\n\
             \x20   const PLACES: &[(&str, &str)] = &[\n{places}    ];\n\
             \n\
             \x20   /// An item's value as the Rust side has it, made as the test runs.\n\
             \x20   type Value = fn() -> String;\n\
             \n\
             \x20   /// The Rust side: each item's key, and its value as the binding has it.\n\
             \x20   const RUST: &[(&str, Value)] = &[\n{rust}    ];\n\
             \n\
             \x20   /// Verifies: {precondition}. Technique: a worked example over each\n\
             \x20   /// item of `probe.list`. Oracle: the C compiler, over the headers the\n\
             \x20   /// binding is generated from -- what the binding writes by hand is\n\
             \x20   /// what they define.\n\
             \x20   #[test]\n\
             \x20   fn what_the_binding_writes_by_hand_is_what_its_headers_define() {{\n\
             \x20       let rust: Vec<(&str, String)> =\n\
             \x20           RUST.iter().map(|(key, value)| (*key, value())).collect();\n\
             \x20       held(\n\
             \x20           &Probe {{\n\
             \x20               c: C,\n\
             \x20               arguments: ARGUMENTS,\n\
             \x20               places: PLACES,\n\
             \x20           }},\n\
             \x20           &rust,\n\
             \x20       );\n\
             \x20   }}\n\
             }}\n",
            name = binding.name(),
            library = binding.library,
            c = self.c,
            precondition = binding.precondition,
        )
    }
}

/// `items` a line each, as the elements of a constant's slice.
fn listed(items: impl Iterator<Item = String>) -> String {
    items.fold(String::new(), |mut text, item| {
        text.push_str("        ");
        text.push_str(&item);
        text.push_str(",\n");
        text
    })
}

/// `literal` as Rust writes it readably: its digits in groups apart by
/// `_` from the right, four of a hexadecimal one and three of a decimal one
/// (Clippy's `unreadable_literal`), the same integer.
fn grouped(literal: &str) -> String {
    let (sign, digits) = literal
        .strip_prefix('-')
        .map_or(("", literal), |digits| ("-", digits));
    let (prefix, digits, size) = digits
        .strip_prefix("0x")
        .map_or(("", digits, 3), |hexadecimal| ("0x", hexadecimal, 4));
    let mut groups: Vec<String> = digits
        .as_bytes()
        .rchunks(size)
        .map(|group| String::from_utf8_lossy(group).into_owned())
        .collect();
    groups.reverse();
    format!("{sign}{prefix}{}", groups.join("_"))
}

/// The probe of the crate at `crate_root`, where it has a [`LIST`]:
/// `src/raw/probe.rs` as [`Probe::written`] writes it, over `headers`
/// said as `over`, `index` and `defines` the generator's readings of the
/// crate's `bindings.h`, its header saying `licence`; none where the crate
/// has no list.
///
/// # Errors
///
/// [`Error`], where the list or `bindings.h` cannot be read, or
/// [`probe`] fails.
pub fn generated(
    crate_root: &Path,
    binding: &Binding,
    headers: &Headers,
    index: &str,
    defines: &str,
    licence: &str,
) -> Result<Option<String>, Error> {
    let read = |name: &str| {
        std::fs::read_to_string(crate_root.join(name)).map_err(|source| Error::Unread {
            path: name.to_owned(),
            source,
        })
    };
    if !crate_root.join(LIST).exists() {
        return Ok(None);
    }
    let made = probe(
        binding,
        headers,
        &read(LIST)?,
        &read(HEADERS)?,
        index,
        defines,
    )?;
    Ok(Some(made.written(binding, &binding.over(headers), licence)))
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_testkit::probe::{CLANG, compared};
    use atomos_testkit::run::Run;
    use atomos_testkit::timeout::Timeout;

    use super::{
        Error, Item, Kind, LIST, PROBE, Probe, declared, defined, generated, grouped, items, probe,
    };
    use crate::binding::generator::{Tools, arguments};
    use crate::binding::{Binding, Enumerators, Headers, Macros, Source};

    /// The licence the fixture's crate is offered under, the workspace's.
    const APACHE: &str = "Apache-2.0";

    /// The tests' library, its headers a sysroot's component below the
    /// directory `include`.
    const FIXTURE: Binding = Binding {
        path: "crates/atomos-fixture",
        library: "Fixture",
        licence: "under the fixture's licence",
        source: Source::Sysroot {
            component: "fixture",
            include: &["include"],
        },
        defines: &[],
        opaque: &[],
        renamed: &[],
        enumerators: Enumerators::Unprefixed,
        macros: Macros::Unsigned,
        precondition: "FX-1",
        subjects: &[],
    };

    /// The fixtures' directory.
    fn fixtures() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/probe")
    }

    /// The fixture `name`, read.
    fn fixture(name: &str) -> String {
        std::fs::read_to_string(fixtures().join(name)).expect("a fixture")
    }

    /// The headers of the tests' library laid below `root`, at release 1
    /// and its pin `0aaa`.
    fn laid(root: &Path) -> Headers {
        Headers {
            version: "1".to_owned(),
            pin: Some("0aaa".to_owned()),
            root: root.to_owned(),
        }
    }

    /// Verifies: REQ-CI-6178. Technique: equivalence partitioning, a line
    /// of each form, and error guessing, a line of each refusal. Oracle:
    /// the list's grammar (the module's documentation) -- each refusal at
    /// its line, naming what is wrong.
    #[test]
    fn a_list_is_read_line_by_line_and_a_line_of_no_form_refused_at_it() {
        let read = items(&fixture("probe.list")).expect("the fixture's list");
        assert_eq!(read.len(), 5);
        assert_eq!(
            read[0],
            Item {
                line: 2,
                kind: Kind::Layout {
                    fields: vec!["x".to_owned(), "y".to_owned()],
                },
                c: "struct:fixture_point".to_owned(),
                rust: "fixture::Point".to_owned(),
            }
        );
        assert_eq!(
            read[4].kind,
            Kind::Call {
                arguments: vec![
                    vec!["0x1ff".to_owned()],
                    vec!["0".to_owned()],
                    vec!["4294967295".to_owned()]
                ],
            }
        );
        let refused = |list: &str| {
            items(list)
                .err()
                .map_or_else(String::new, |error| error.to_string())
        };
        for (list, why) in [
            (
                "layout x\n",
                "1: a line is a form, a C name and a Rust path",
            ),
            ("\n# a comment\nsize x y\n", "3: size is no form"),
            ("layout x a-b\n", "1: a-b is no Rust path"),
            ("layout 9x y\n", "1: 9x is no C type"),
            ("layout struct:9 y\n", "1: struct:9 is no C type"),
            ("layout x y a..b\n", "1: a..b is no field"),
            ("const x:y z\n", "1: x:y is no C name"),
            (
                "const X y 1\n",
                "1: a constant takes nothing after its Rust path",
            ),
            ("call f g\n", "1: a call takes one argument list at least"),
            ("call f g 0x\n", "1: 0x is no integer literal"),
            ("call f g 1.5\n", "1: 1.5 is no integer literal"),
            ("call f g --1\n", "1: --1 is no integer literal"),
            (
                "call f g 1,2 3\n",
                "1: each argument list of a call has as many",
            ),
            ("const X a\nconst X b\n", "2: const X value is probed twice"),
            ("call f g 1 1\n", "1: call f(1) value is probed twice"),
        ] {
            assert!(
                refused(list).starts_with(&format!("probe.list, line {why}")),
                "{list:?}: {}",
                refused(list)
            );
        }
        assert_eq!(
            Error::Malformed {
                line: 3,
                why: "x".to_owned()
            }
            .to_string(),
            "probe.list, line 3: x"
        );
    }

    /// Verifies: REQ-CI-6178. Technique: equivalence partitioning. Oracle:
    /// the forms `c-index-test -index-file` and `clang -E -dD` write --
    /// a declaration's line from its location, a definition before a mere
    /// declaration; a macro's line counted from the marker before it.
    #[test]
    fn each_name_is_placed_at_its_header_s_line() {
        let index = "[indexDeclaration]: kind: function | name: f | loc: /i/a.h:3:5 | isDef: 0\n\
                     [indexDeclaration]: kind: function | name: f | loc: /i/a.h:9:5 | isDef: 1\n\
                     [indexDeclaration]: kind: function | name: f | loc: /i/a.h:12:5 | isDef: 1\n\
                     [indexDeclaration]: kind: struct | name: s | loc: /i/b.h:4:8 | isDef: 1\n\
                     [indexDeclaration]: kind: struct | name: t | loc: nowhere | isDef: 1\n\
                     [indexDeclaration]: kind: struct | name: u | loc: /i/b.h:x:8 | isDef: 1\n\
                     [indexDeclaration]: kind: struct | loc: /i/b.h:5:8\n\
                     [indexEntityReference]: name: f | loc: /i/c.h:1:1\n";
        let found = declared(index);
        assert_eq!(found["f"], ("/i/a.h".to_owned(), 9));
        assert_eq!(found["s"], ("/i/b.h".to_owned(), 4));
        assert_eq!(found.len(), 2, "{found:?}");
        let defines = "# 1 \"<built-in>\" 1\n#define BUILT 1\n\
                       # 10 \"/i/a.h\" 2\n\n#define A 1\n#define \n\
                       # 30 \"/i/b.h\"\n#define B(x) x\n# x \"/i/c.h\"\n#define C 2\n\
                       # 40 \"/i/a.h\"\n#define A 3\n";
        let found = defined(defines);
        assert_eq!(found["A"], ("/i/a.h".to_owned(), 40));
        assert_eq!(found["B"], ("/i/b.h".to_owned(), 30));
        assert_eq!(found["C"], ("/i/b.h".to_owned(), 32));
        assert!(!found.contains_key("BUILT"), "a macro of no header's");
        assert_eq!(defined("#define EARLY 1\n").len(), 0, "before any marker");
    }

    /// Verifies: REQ-CI-6178. Technique: boundary values. Oracle: Rust's
    /// integer literals -- the same integer, its digits grouped from the
    /// right.
    #[test]
    fn a_literal_is_grouped_as_rust_reads_it_readably() {
        for (literal, written) in [
            ("0", "0"),
            ("123", "123"),
            ("1234", "1_234"),
            ("-4294967295", "-4_294_967_295"),
            ("0x1ff", "0x1ff"),
            ("0x80000016", "0x8000_0016"),
            ("0xFFFFFFFFFFFFFFFF", "0xFFFF_FFFF_FFFF_FFFF"),
        ] {
            assert_eq!(grouped(literal), written);
        }
    }

    /// The tests' library laid below a directory of the test's own, read by
    /// clang's index and preprocessor as the generator reads a binding's,
    /// its `fixture.h` changed as `changed` says: the directory, and the
    /// probe of the fixture's list.
    fn probed(changed: impl Fn(&str) -> String) -> (tempfile::TempDir, Result<Probe, Error>) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        std::fs::create_dir_all(root.join("include")).expect("made");
        std::fs::write(
            root.join("include/fixture.h"),
            changed(&fixture("fixture.h")),
        )
        .expect("written");
        std::fs::copy(fixtures().join("bindings.h"), root.join("bindings.h")).expect("copied");
        let tools = Tools::installed();
        let clang = arguments(&FIXTURE, &root.to_string_lossy());
        let asked = |program: &Path, first: &[&str]| {
            let said = Run::new(program)
                .args(first)
                .args(&clang)
                .current_dir(root)
                .timeout(Timeout::Start)
                .output()
                .expect("run");
            assert!(
                said.status.success(),
                "{}",
                String::from_utf8_lossy(&said.stderr)
            );
            String::from_utf8_lossy(&said.stdout).into_owned()
        };
        let index = asked(&tools.index, &["-index-file", "bindings.h"]);
        let defines = asked(&tools.preprocessor, &["-E", "-dD", "bindings.h"]);
        let made = probe(
            &FIXTURE,
            &laid(root),
            &fixture("probe.list"),
            &fixture("bindings.h"),
            &index,
            &defines,
        );
        (directory, made)
    }

    /// What a binding of the tests' library that wrote its items right
    /// says of them from the Rust side.
    fn right() -> Vec<(&'static str, String)> {
        [
            ("layout struct:fixture_point size", "16"),
            ("layout struct:fixture_point align", "8"),
            ("layout struct:fixture_point offset x", "0"),
            ("layout struct:fixture_point offset y", "8"),
            ("layout fixture_word size", "8"),
            ("layout fixture_word align", "8"),
            ("const FIXTURE_FLAG value", "2147483648"),
            ("call FIXTURE_SHIFT(1) value", "16"),
            ("call FIXTURE_SHIFT(-3) value", "-48"),
            ("call fixture_lowest(0x1ff) value", "255"),
            ("call fixture_lowest(0) value", "0"),
            ("call fixture_lowest(4294967295) value", "255"),
        ]
        .into_iter()
        .map(|(key, value)| (key, value.to_owned()))
        .collect()
    }

    /// The line of `fixture.h` that holds `text`, counted from one.
    fn line_of(text: &str) -> usize {
        fixture("fixture.h")
            .lines()
            .position(|line| line.contains(text))
            .expect("a line of the fixture")
            + 1
    }

    /// Verifies: REQ-CI-6178. Technique: a worked example, LLVM 19's
    /// clang, `c-index-test` and the test kit's probe run. Oracle: the C
    /// compiler over the fixture's header -- the probe of items written
    /// right holds, each item placed at its definition's line; and the
    /// file the generator writes of it is the golden.
    #[test]
    fn the_probe_of_items_written_right_holds_and_names_each_definition_s_line() {
        let (directory, made) = probed(str::to_owned);
        let made = made.expect("probed");
        assert_eq!(
            made.places,
            [
                ("struct:fixture_point", line_of("struct fixture_point {")),
                ("fixture_word", line_of("typedef unsigned long")),
                ("FIXTURE_FLAG", line_of("#define FIXTURE_FLAG")),
                ("FIXTURE_SHIFT", line_of("#define FIXTURE_SHIFT")),
                ("fixture_lowest", line_of("static inline int")),
            ]
            .map(|(name, line)| (name.to_owned(), format!("<fixture.h>:{line}")))
        );
        assert_eq!(made.arguments, ["-I$ATOMOS_SYSROOT/include"]);
        assert_eq!(ran(&made, &right(), directory.path()), Ok(()));
        let written = made.written(
            &FIXTURE,
            "the sysroot's fixture 1, its pin 0aaa",
            "Apache-2.0",
        );
        atomos_testkit::golden::held(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/binding/probe.rs.txt"),
            written,
        );
    }

    /// What the test kit's run of `made` says against `rust`, the
    /// sysroot at `root`.
    fn ran(made: &Probe, rust: &[(&str, String)], root: &Path) -> Result<(), String> {
        let arguments: Vec<&str> = made.arguments.iter().map(String::as_str).collect();
        let places: Vec<(&str, &str)> = made
            .places
            .iter()
            .map(|(name, place)| (name.as_str(), place.as_str()))
            .collect();
        let probe = atomos_testkit::probe::Probe {
            c: &made.c,
            arguments: &arguments,
            places: &places,
        };
        compared(&probe, rust, Some(&root.to_string_lossy()), CLANG)
            .map_err(|failed| atomos_error::said(&failed))
    }

    /// Verifies: REQ-CI-6178. Technique: error guessing, the breakers of
    /// the header probe. Oracle: the C compiler over a fixture header
    /// changed under items written right -- a field moved, a size changed,
    /// a constant changed and a macro's result changed each fail, naming
    /// the item, both values and its definition's line.
    #[test]
    fn a_header_that_moved_under_its_hand_items_fails_naming_the_item_and_its_line() {
        for (from, to, said) in [
            (
                "  int x;\n  long y;",
                "  long y;\n  int x;",
                "layout struct:fixture_point offset x: C 8 (<fixture.h>:{struct}), Rust 0",
            ),
            (
                "  long y;\n};",
                "  long y;\n  long z;\n};",
                "layout struct:fixture_point size: C 24 (<fixture.h>:{struct}), Rust 16",
            ),
            (
                "0x7fffffff + 1)",
                "0x7fffffff + 2)",
                "const FIXTURE_FLAG value: C 2147483649 (<fixture.h>:{flag}), Rust 2147483648",
            ),
            (
                "((n) << 4)",
                "((n) << 5)",
                "call FIXTURE_SHIFT(1) value: C 32 (<fixture.h>:{shift}), Rust 16",
            ),
        ] {
            let (directory, made) = probed(|text| text.replacen(from, to, 1));
            let made = made.expect("probed");
            let why = ran(&made, &right(), directory.path()).expect_err("a breaker fails");
            let expected = said
                .replace("{struct}", &line_of("struct fixture_point {").to_string())
                .replace("{flag}", &line_of("#define FIXTURE_FLAG").to_string())
                .replace("{shift}", &line_of("#define FIXTURE_SHIFT").to_string());
            assert!(why.contains(&expected), "{from:?}: {why}");
        }
        let (_directory, made) = probed(|text| text.replace("FIXTURE_FLAG", "FIXTURE_OTHER"));
        assert!(
            matches!(made, Err(Error::Undefined { line: 4, ref name }) if name == "FIXTURE_FLAG"),
            "{made:?}"
        );
    }

    /// Verifies: REQ-CI-6178. Technique: equivalence partitioning and error
    /// guessing. Oracle: the generator's specification -- a crate without
    /// a list has no probe; one with it has the file, or a failure naming
    /// what could not be read, a header outside the binding's directories,
    /// or a program that would end its raw string.
    #[test]
    fn a_crate_s_probe_is_written_where_it_has_a_list() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let headers = laid(Path::new("/s"));
        assert_eq!(LIST, "probe.list");
        assert_eq!(PROBE, "src/raw/probe.rs");
        assert!(matches!(
            generated(root, &FIXTURE, &headers, "", "", APACHE),
            Ok(None)
        ));
        std::fs::write(root.join(LIST), "const A x\n").expect("written");
        let unread = generated(root, &FIXTURE, &headers, "", "", APACHE);
        assert!(
            unread.is_err_and(|error| atomos_error::said(&error).contains("bindings.h could not")),
        );
        std::fs::write(root.join("bindings.h"), "#include <a.h>\n").expect("written");
        let defines = "# 1 \"/s/include/a.h\"\n#define A 1\n";
        let written = generated(root, &FIXTURE, &headers, "", defines, "MIT OR Apache-2.0")
            .expect("generated")
            .expect("a probe");
        assert!(
            written.starts_with("// SPDX-License-Identifier: MIT OR Apache-2.0\n"),
            "the crate's licence: {written}"
        );
        assert!(written.contains("(\"A\", \"<a.h>:1\")"), "{written}");
        assert!(written.contains("crate::raw::x.to_string()"), "{written}");
        let outside = generated(
            root,
            &FIXTURE,
            &headers,
            "",
            "# 1 \"/elsewhere/a.h\"\n#define A 1\n",
            APACHE,
        );
        assert!(matches!(outside, Err(Error::Outside(_))), "{outside:?}");
        std::fs::write(root.join("bindings.h"), "/* \"# \"## */\n").expect("written");
        let quoted = generated(root, &FIXTURE, &headers, "", defines, APACHE)
            .expect("generated")
            .expect("a probe");
        assert!(
            quoted.contains("const C: &str = r###\"") && quoted.contains("\"###;"),
            "a raw string no `\"##` inside ends: {quoted}"
        );
    }
}
