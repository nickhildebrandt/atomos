// SPDX-License-Identifier: Apache-2.0

//! bindgen's output made a binding's `src/raw/ffi.rs` (decisions 0261 and 0422): the
//! changes the file holds beyond bindgen's translation of the headers, each
//! a pure function of bindgen's output, clang's index of the headers,
//! their macro definitions and the binding's own words ([`Binding`]):
//!
//! 1. the file's header ([`header`]) above its first line;
//! 2. before every item but a `pub use` alias a `///` naming the C
//!    declaration and the header that holds it ([`Places::doc`]), a header
//!    named as a C file includes it from the binding's directories
//!    ([`Directories`]: a sysroot's before the system's), and a constant of
//!    an enumeration named after the enumeration whose constant it is -- one
//!    C leaves unnamed as an anonymous enumeration --, whether bindgen names
//!    it after the enumeration or by its own name ([`super::Enumerators`]);
//! 3. bindgen's `allow` on a layout assertion becomes an `expect` of
//!    exactly the lint that fires there, with its reason, or goes;
//! 4. a C parameter named `e` or `err` is named by its type, as the
//!    binding's renames say;
//! 5. each derive's traits in std's documented order, as §5d rule 24 holds
//!    every file to: bindgen derives std's traits alone, and writes `Copy`
//!    before `Clone`;
//! 6. the binding's link attributes and `SAFETY:` comment above the one
//!    `unsafe extern "C"` block -- the comment alone where the crate's
//!    build script links the sysroot's library ([`super::Source`]) -- and
//!    the callback line above each `unsafe extern "C" fn` type, inside its
//!    `Option<` where bindgen wrote the type on the line after its field's
//!    name ([`callback_opened`]): rustfmt drops a comment between a field's
//!    colon and its type, and keeps one in the type's brackets;
//! 7. a `va_list`, which bindgen declares a pointer to the C library's
//!    `__va_list_tag`, is `core::ffi::VaList<'_>` -- the type Rust passes
//!    as C's `va_list`, stable since Rust 1.99.0 (decision 0422 §3.3) --
//!    and `__va_list_tag` goes with its layout assertion and its aliases
//!    ([`va_listed`]);
//! 8. a function the list marks `safe` is declared `safe fn`, its `///`
//!    naming the precondition its line names, where it takes and answers
//!    no pointer, callback or handle and takes no variadic argument
//!    (decision 0422 §3.4).
//!
//! rustfmt runs on the result afterwards ([`super::generator`]). A
//! construct no step places stops the generation, naming it: nothing is
//! written that the steps do not account for -- a Rust `enum` among them,
//! since a C enumeration is constants of its type (bindgen's
//! `--default-enum-style consts`), and an enumeration Rust would make of it
//! takes a value outside it for undefined behaviour (decision 0422 §3.3).

use std::collections::BTreeMap;
use std::path::Path;

use super::generator::{List, Patterns};
use super::{Binding, Headers, Source};

/// The traits std derives, in the order std documents them (§5d rule 24).
const STD: [&str; 9] = [
    "Debug",
    "Clone",
    "Copy",
    "PartialEq",
    "Eq",
    "PartialOrd",
    "Ord",
    "Hash",
    "Default",
];

/// The attribute bindgen writes on a layout assertion.
const LAYOUT_ALLOW: &str = "#[allow(clippy::unnecessary_operation, clippy::identity_op)]";

/// The line an opaque struct's or union's one field is, as bindgen writes
/// it.
const OPAQUE_FIELD: &str = "_unused: [u8; 0],";

/// The one block of foreign declarations, as bindgen writes it merged.
const EXTERN_BLOCK: &str = "unsafe extern \"C\" {";

/// A callback's type, as bindgen writes it.
const CALLBACK: &str = "unsafe extern \"C\" fn";

/// The C library's structure behind a `va_list`, as bindgen names it.
const VA_LIST_TAG: &str = "__va_list_tag";

/// A `va_list` parameter, as bindgen writes it: the array type decayed to
/// a pointer to its element.
const VA_LIST_PARAMETER: &str = "*mut __va_list_tag";

/// What a `va_list` parameter is written as: Rust's `VaList`, ABI-compatible
/// with C's `va_list` passed to a function, stable since Rust 1.99.0 (the
/// pinned toolchain's `library/core/src/ffi/va_list.rs`, `#[stable(feature
/// = "c_variadic", since = "1.99.0")]`; rust-lang/rust#155697).
const VA_LIST: &str = "::core::ffi::VaList<'_>";

/// What bindgen names an enumeration C leaves unnamed, its number after.
const ANONYMOUS: &str = "_bindgen_ty_";

/// The directories the C headers are under, the architecture's first.
const INCLUDES: [&str; 2] = ["/usr/include/x86_64-linux-gnu", "/usr/include"];

/// Why bindgen's output could not be made the binding: a construct none of
/// the steps places, named.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unannotated {
    /// A header outside every directory a header is included from.
    #[error("{path} is outside every directory a header is included from")]
    Outside {
        /// The header's path.
        path: String,
    },
    /// An item no header declares or defines, as the index and the
    /// definitions place them.
    #[error("no header declares or defines the {kind} {name}")]
    Unplaced {
        /// The item's kind, as bindgen writes it (`const`, `struct`, ...).
        kind: String,
        /// Its name.
        name: String,
    },
    /// A parameter named `e` or `err` whose type the binding gives no name
    /// for.
    #[error("a parameter {parameter} of type {kind} has no name in the binding's renames")]
    Unnamed {
        /// The parameter's name.
        parameter: String,
        /// Its type.
        kind: String,
    },
    /// An attribute that lifts a lint, on something other than a layout
    /// assertion, or one no step knows.
    #[error("an allow no step places: {line}")]
    Allowed {
        /// The line.
        line: String,
    },
    /// A derive of a trait std does not derive.
    #[error("a derive of a trait std does not derive: {traits:?}")]
    Underived {
        /// The traits.
        traits: Vec<String>,
    },
    /// Attributes at the end of bindgen's output, on no item.
    #[error("attributes on no item: {attributes:?}")]
    Unattached {
        /// The attributes.
        attributes: Vec<String>,
    },
    /// A Rust enumeration, which no C enumeration is made: a value outside
    /// it would be undefined behaviour (decision 0422 §3.3).
    #[error(
        "bindgen's output declares the Rust enum {name}, where a C enumeration is constants of \
         its type"
    )]
    Enumeration {
        /// Its name.
        name: String,
    },
    /// A function the list marks `safe` that takes what only `unsafe` can
    /// be trusted with.
    #[error("{symbol} is marked safe in bindings.list, but it takes {taken} (decision 0422 §3.4)")]
    Unsafe {
        /// The function.
        symbol: String,
        /// What it takes: a pointer, a callback, a handle, a variadic
        /// argument.
        taken: String,
    },
    /// A function the list marks `safe` that bindgen's output does not
    /// declare as a function.
    #[error("{symbol} is marked safe in bindings.list, but no function of that name is declared")]
    Unfunctioned {
        /// The symbol.
        symbol: String,
    },
    /// The C library's `__va_list_tag` where no step places it: not the one
    /// structure bindgen writes for a `va_list`.
    #[error("__va_list_tag where no step places it: {line}")]
    VaList {
        /// The line.
        line: String,
    },
    /// Not exactly one block of foreign declarations.
    #[error(
        "bindgen's output holds {count} blocks of foreign declarations, where it is told to merge them into one"
    )]
    Blocks {
        /// How many it holds.
        count: usize,
    },
    /// A block of foreign declarations in a plugin interface's binding,
    /// which links nothing.
    #[error(
        "bindgen's output holds {count} blocks of foreign declarations, where a plugin \
         interface's declares no function: its plugins are loaded by their path, never linked"
    )]
    Linked {
        /// How many it holds.
        count: usize,
    },
}

/// Where a binding's headers are: the directories that hold the library's
/// own, and every directory a header is included from, in the order the
/// compiler searches them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directories {
    /// The directories of the library's own headers; a header outside
    /// them is the C library's.
    own: Vec<String>,
    /// Every directory a header is included from, searched first to last.
    included: Vec<String>,
}

impl Directories {
    /// `binding`'s, a sysroot's headers laid below `root`: for a package,
    /// its directory of the library's headers, and the system's include
    /// directories; for a plugin interface, its directory of the
    /// interface's headers, and its directories searched before the
    /// system's; for a component of the sysroot, its directories below
    /// `root`, searched before the system's, as clang is handed them
    /// ([`super::generator::arguments`]).
    #[must_use]
    pub fn of(binding: &Binding, root: &Path) -> Self {
        let system = INCLUDES.iter().map(|directory| (*directory).to_owned());
        match binding.source {
            Source::Package { headers, .. } => Self {
                own: vec![headers.to_owned()],
                included: system.collect(),
            },
            Source::Interface {
                headers, include, ..
            } => Self {
                own: vec![headers.to_owned()],
                included: include
                    .iter()
                    .map(|directory| (*directory).to_owned())
                    .chain(system)
                    .collect(),
            },
            Source::Sysroot { include, .. } => {
                let root = root.to_string_lossy();
                let own: Vec<String> = include
                    .iter()
                    .map(|directory| format!("{}/{directory}", root.trim_end_matches('/')))
                    .collect();
                Self {
                    included: own.iter().cloned().chain(system).collect(),
                    own,
                }
            }
        }
    }

    /// Whose declaration a header at `path` holds: `library`'s, where it
    /// is under one of its own directories, and the C library's otherwise.
    #[must_use]
    pub fn owner(&self, library: &str, path: &str) -> String {
        if self
            .own
            .iter()
            .any(|directory| below(path, directory).is_some())
        {
            format!("{library}'s")
        } else {
            "The C library's".to_owned()
        }
    }

    /// A header's path as a C file includes it: `<openssl/ssl.h>`, from
    /// the first directory it is under.
    ///
    /// # Errors
    ///
    /// [`Unannotated::Outside`] for a path under none of them.
    pub fn include(&self, path: &str) -> Result<String, Unannotated> {
        self.included
            .iter()
            .find_map(|directory| below(path, directory))
            .map(|relative| format!("<{relative}>"))
            .ok_or_else(|| Unannotated::Outside {
                path: path.to_owned(),
            })
    }
}

/// `path` below `directory`, where it is under it.
fn below<'a>(path: &'a str, directory: &str) -> Option<&'a str> {
    path.strip_prefix(directory)?.strip_prefix('/')
}

/// Where the headers place each C name: what the index declares, and what
/// the preprocessor defines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// Each declared name: its header, and whether that is its definition.
    declared: BTreeMap<String, (String, bool)>,
    /// Each macro: its header.
    defined: BTreeMap<String, String>,
    /// Each opaque struct's or union's tag in bindgen's output.
    opaque: Vec<String>,
    /// Each tag a typedef of bindgen's output names, the first typedef's.
    aliases: BTreeMap<String, String>,
    /// Each constant of bindgen's output whose type is a name: that name.
    typed: BTreeMap<String, String>,
    /// Where the headers are.
    directories: Directories,
}

/// The value of `key` among the ` | `-separated `key: value` parts of a
/// line of `c-index-test -index-file`: the last part of that key.
fn field<'a>(parts: &[(&str, &'a str)], key: &str) -> Option<&'a str> {
    parts
        .iter()
        .rev()
        .find_map(|(name, value)| (*name == key).then_some(*value))
}

/// The records of `index`, `c-index-test -index-file`'s output, one each:
/// a line it begins with `[` and the kind of the record, and, where a
/// declaration carries a documentation comment -- whose tree it writes
/// on lines of their own between the declaration's cursor and the rest of
/// its fields, each line `// CHECK:` --, those fields, from ` | loc: ` on,
/// taken from the line that ends the tree (SPA's headers, documented
/// for Doxygen, D-20261229-1411).
fn records(index: &str) -> Vec<String> {
    let mut records: Vec<String> = Vec::new();
    for line in index.lines() {
        if line.starts_with('[') {
            records.push(line.to_owned());
        } else if let (Some(record), Some(at)) = (records.last_mut(), line.find(" | loc: ")) {
            record.push_str(&line[at..]);
        }
    }
    records
}

/// The names `index` -- `c-index-test -index-file`'s output -- declares,
/// each with its header and whether it is defined there: a definition is
/// kept before a mere declaration, and the first of each otherwise.
#[must_use]
pub fn declared(index: &str) -> BTreeMap<String, (String, bool)> {
    let mut declared: BTreeMap<String, (String, bool)> = BTreeMap::new();
    for line in &records(index) {
        if !line.starts_with("[indexDeclaration]:") {
            continue;
        }
        let parts: Vec<(&str, &str)> = line
            .split(" | ")
            .filter_map(|part| part.split_once(": "))
            .collect();
        let (Some(name), Some(location)) = (field(&parts, "name"), field(&parts, "loc")) else {
            continue;
        };
        if name == "<anon-tag>" || name.is_empty() || location.is_empty() {
            continue;
        }
        let path = location
            .rsplitn(3, ':')
            .last()
            .unwrap_or_default()
            .to_owned();
        let definition = field(&parts, "isDef") == Some("1");
        let known = declared.get(name).map(|(_, defined)| *defined);
        if known.is_none() || (definition && known == Some(false)) {
            declared.insert(name.to_owned(), (path, definition));
        }
    }
    declared
}

/// The macros `defines` -- `clang -E -dD`'s output -- defines, each with
/// the header its line marker last named, where that is a path.
#[must_use]
pub fn defined(defines: &str) -> BTreeMap<String, String> {
    let mut macros = BTreeMap::new();
    let mut current: Option<&str> = None;
    for line in defines.lines() {
        if let Some(rest) = line.strip_prefix("# ") {
            let digits = rest
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(rest.len());
            if let Some(quoted) = rest[digits..].strip_prefix(" \"")
                && digits > 0
                && let Some((path, _)) = quoted.split_once('"')
                && !path.is_empty()
            {
                current = Some(path);
                continue;
            }
        }
        if let Some(name) = line.strip_prefix("#define ").map(identifier)
            && !name.is_empty()
            && let Some(path) = current.filter(|path| path.starts_with('/'))
        {
            macros.insert(name.to_owned(), path.to_owned());
        }
    }
    macros
}

/// The C identifier `text` starts with; empty where it starts with none.
#[must_use]
pub fn identifier(text: &str) -> &str {
    let mut end = 0;
    for (at, character) in text.char_indices() {
        let allowed = character == '_'
            || character.is_ascii_alphabetic()
            || (at > 0 && character.is_ascii_digit());
        if !allowed {
            break;
        }
        end = at + character.len_utf8();
    }
    &text[..end]
}

/// An item of bindgen's output: its indentation, its kind's first word and
/// its name, where `line` declares one (`pub fn`, `pub type`, `pub
/// struct`, `pub union`, `pub const`, `pub static` and `pub static mut`).
#[must_use]
pub fn item(line: &str) -> Option<(&str, &str, &str)> {
    let rest = line.trim_start();
    let indent = &line[..line.len() - rest.len()];
    let rest = rest.strip_prefix("pub ")?;
    let (kind, rest) = [
        "type ",
        "struct ",
        "union ",
        "const ",
        "fn ",
        "safe fn ",
        "static mut ",
        "static ",
    ]
    .iter()
    .find_map(|keyword| rest.strip_prefix(keyword).map(|rest| (*keyword, rest)))?;
    let name = identifier(rest);
    let kind = kind.split(' ').next().unwrap_or(kind);
    (!name.is_empty()).then_some((indent, kind, name))
}

impl Places {
    /// Where the headers under `directories` place each name, as `index`
    /// and `defines` say, and what of bindgen's output `lines` is opaque, a
    /// typedef's or a constant of a named type.
    #[must_use]
    pub fn of(index: &str, defines: &str, lines: &[&str], directories: &Directories) -> Self {
        let mut aliases = BTreeMap::new();
        let mut opaque = Vec::new();
        let mut typed = BTreeMap::new();
        for (number, line) in lines.iter().enumerate() {
            if let Some((name, kind)) = line
                .trim_start()
                .strip_prefix("pub const ")
                .and_then(|rest| rest.split_once(": "))
                .and_then(|(name, rest)| Some((name, rest.split_once(" = ")?.0)))
                && identifier(kind) == kind
                && !kind.is_empty()
            {
                typed.insert(name.to_owned(), kind.to_owned());
            }
            if let Some((alias, tag)) = line
                .strip_prefix("pub type ")
                .and_then(|rest| rest.strip_suffix(';'))
                .and_then(|rest| rest.split_once(" = "))
                && !alias.is_empty()
                && identifier(alias) == alias
                && !tag.is_empty()
                && identifier(tag) == tag
            {
                aliases
                    .entry(tag.to_owned())
                    .or_insert_with(|| alias.to_owned());
            }
            if let Some((_, "struct" | "union", name)) = item(line)
                && lines
                    .get(number + 1)
                    .is_some_and(|next| next.trim() == OPAQUE_FIELD)
            {
                opaque.push(name.to_owned());
            }
        }
        Self {
            declared: declared(index),
            defined: defined(defines),
            opaque,
            aliases,
            typed,
            directories: directories.clone(),
        }
    }

    /// The `///` line's text for the item `name` of `kind`: whose
    /// declaration it is and the header that holds it.
    ///
    /// # Errors
    ///
    /// [`Unannotated`], where no header places it or a header is outside
    /// every directory a header is included from.
    pub fn doc(&self, binding: &Binding, kind: &str, name: &str) -> Result<String, Unannotated> {
        let owner = |path: &str| -> Result<(String, String), Unannotated> {
            Ok((
                self.directories.owner(binding.library, path),
                self.directories.include(path)?,
            ))
        };
        if let Some(align) = name.strip_prefix("__BindgenOpaqueArray") {
            return Ok(format!(
                "bindgen's own: the storage of an opaque C type, `T` aligned to {align} bytes."
            ));
        }
        if kind == "const" {
            if let Some(path) = self.defined.get(name) {
                let (owner, include) = owner(path)?;
                return Ok(format!("{owner} `{name}`, defined in `{include}`."));
            }
            // An enumerator under its own name, as bindgen names it where
            // it prepends no enum's name, typed by its enum:
            // `ZFS_TYPE_FILESYSTEM` of `zfs_type_t`. A C name the index
            // declares that bindgen writes as a `const` is an enumerator:
            // a variable is a `static`.
            // An enumeration with no name of its own bindgen names
            // `_bindgen_ty_<n>`, which is no C name to say.
            if let (Some((path, _)), Some(parent)) = (self.declared.get(name), self.typed.get(name))
            {
                let (owner, include) = owner(path)?;
                let enumeration = if parent.starts_with(ANONYMOUS) {
                    "an anonymous enumeration".to_owned()
                } else {
                    format!("`{parent}`")
                };
                return Ok(format!(
                    "{owner} `{name}`, an enumerator of {enumeration}, defined in `{include}`."
                ));
            }
            // An enumerator, which bindgen names after its enum's typedef:
            // `point_conversion_form_t_POINT_CONVERSION_UNCOMPRESSED`.
            if let Some((parent, child)) = self.split(name) {
                let (owner, include) = owner(&self.declared[child].0)?;
                return Ok(format!(
                    "{owner} `{child}`, an enumerator of `{parent}`, defined in `{include}`."
                ));
            }
            return Err(unplaced(kind, name));
        }
        let opaque = self.opaque.iter().any(|tag| tag == name);
        if let Some((path, definition)) = self.declared.get(name).filter(|_| !opaque) {
            let (owner, include) = owner(path)?;
            let verb = if *definition && matches!(kind, "struct" | "union") {
                "defined"
            } else {
                "declared"
            };
            return Ok(format!("{owner} `{name}`, {verb} in `{include}`."));
        }
        if opaque {
            // An opaque tag: declared where the typedef naming it is, if
            // one does.
            let path = self
                .aliases
                .get(name)
                .and_then(|alias| self.declared.get(alias))
                .or_else(|| self.declared.get(name))
                .ok_or_else(|| unplaced(kind, name))?;
            let (owner, include) = owner(&path.0)?;
            return Ok(format!(
                "{owner} `struct {name}`, declared (opaque) in `{include}`."
            ));
        }
        if let Some((parent, number)) = name.rsplit_once("__bindgen_ty_")
            && !number.is_empty()
            && number.bytes().all(|byte| byte.is_ascii_digit())
            && let Some((path, _)) = self.declared.get(parent)
        {
            let (owner, include) = owner(path)?;
            return Ok(format!(
                "The anonymous {kind} inside {owner} `{parent}`, defined in `{include}`."
            ));
        }
        if let Some((parent, child)) = self.split(name) {
            let (owner, include) = owner(&self.declared[child].0)?;
            return Ok(format!(
                "The {kind} `{child}` inside {owner} `{parent}`, defined in `{include}`."
            ));
        }
        Err(unplaced(kind, name))
    }

    /// `name` cut at its first underscore after which both halves are
    /// declared: a nested item's parent and its own name, as bindgen joins
    /// them.
    fn split<'a>(&self, name: &'a str) -> Option<(&'a str, &'a str)> {
        name.match_indices('_').find_map(|(cut, _)| {
            let (parent, child) = (&name[..cut], &name[cut + 1..]);
            (self.declared.contains_key(parent) && self.declared.contains_key(child))
                .then_some((parent, child))
        })
    }
}

/// The finding of an item no header places.
fn unplaced(kind: &str, name: &str) -> Unannotated {
    Unannotated::Unplaced {
        kind: kind.to_owned(),
        name: name.to_owned(),
    }
}

/// `line` with each parameter named `e` or `err` named by its type, as
/// the binding's renames say.
///
/// # Errors
///
/// [`Unannotated::Unnamed`] for a type the renames do not name.
pub fn renamed(binding: &Binding, line: &str) -> Result<String, Unannotated> {
    let mut out = String::with_capacity(line.len());
    let mut at = 0;
    while at < line.len() {
        let rest = &line[at..];
        let boundary = line[..at]
            .chars()
            .next_back()
            .is_none_or(|before| !(before == '_' || before.is_ascii_alphanumeric()));
        let parameter = ["e", "err"].into_iter().find(|name| {
            rest.strip_prefix(name)
                .is_some_and(|after| after.starts_with(": "))
        });
        if let Some(parameter) = parameter.filter(|_| boundary) {
            let after = &rest[parameter.len() + 2..];
            let mut pointers = after;
            while let Some(next) = pointers
                .strip_prefix("*mut ")
                .or_else(|| pointers.strip_prefix("*const "))
            {
                pointers = next;
            }
            let end = pointers
                .char_indices()
                .find(|(index, character)| {
                    !(*character == '_'
                        || *character == ':'
                        || character.is_ascii_alphabetic()
                        || (*index > 0 && character.is_ascii_digit()))
                })
                .map_or(pointers.len(), |(index, _)| index);
            if end > 0 {
                let kind = &pointers[..end];
                let name = binding
                    .renamed
                    .iter()
                    .find_map(|(of, name)| (*of == kind).then_some(*name))
                    .ok_or_else(|| Unannotated::Unnamed {
                        parameter: parameter.to_owned(),
                        kind: kind.to_owned(),
                    })?;
                let stars = &after[..after.len() - pointers.len()];
                for part in [name, ": ", stars, kind] {
                    out.push_str(part);
                }
                at += parameter.len() + 2 + stars.len() + end;
                continue;
            }
        }
        let character = rest.chars().next().unwrap_or_default();
        out.push(character);
        at += character.len_utf8();
    }
    Ok(out)
}

/// The `expect` a layout assertion's `block` takes: of `identity_op`,
/// where it subtracts the expected offset 0 -- inside a const block
/// clippy's `unnecessary_operation` does not fire --, and none where it
/// does not.
fn assertion_expect(block: &str) -> Option<String> {
    if !block.contains("- 0usize]") {
        return None;
    }
    let tested = block
        .split("[\"Size of ")
        .nth(1)
        .map_or("", |rest| identifier(rest));
    Some(format!(
        "#[expect(clippy::identity_op, reason = \"bindgen's layout assertion of {tested}: it \
         subtracts the expected offset 0 as it does every other, so that the index fails the \
         build on a mismatch\")]"
    ))
}

/// A derive's line, its traits in std's order.
///
/// # Errors
///
/// [`Unannotated::Underived`] for a trait std does not derive, which no
/// step places.
pub fn derived(line: &str) -> Result<String, Unannotated> {
    let (head, rest) = line.split_once("#[derive(").unwrap_or((line, ""));
    let rest = rest.strip_suffix(")]").unwrap_or(rest);
    let mut names: Vec<&str> = rest.split(',').map(str::trim).collect();
    let unknown: Vec<String> = names
        .iter()
        .filter(|name| !STD.contains(name))
        .map(|name| (*name).to_owned())
        .collect();
    if !unknown.is_empty() {
        return Err(Unannotated::Underived { traits: unknown });
    }
    names.sort_by_key(|name| STD.iter().position(|known| known == name));
    Ok(format!("{head}#[derive({})]", names.join(", ")))
}

/// bindgen's output `body` with each `va_list` Rust's: every parameter
/// `*mut __va_list_tag` written `::core::ffi::VaList<'_>`, and the
/// structure bindgen writes for it -- with its attributes and its layout
/// assertion -- and the aliases of it gone (`va_list`,
/// `__builtin_va_list`).
///
/// # Errors
///
/// [`Unannotated::VaList`], for an `__va_list_tag` or an alias of it that
/// is none of these, or a structure of it that does not close.
pub fn va_listed(body: &str) -> Result<String, Unannotated> {
    if !body.contains(VA_LIST_TAG) {
        return Ok(body.to_owned());
    }
    let lines: Vec<&str> = body.split('\n').collect();
    let structure = format!("pub struct {VA_LIST_TAG} {{");
    let mut kept: Vec<&str> = Vec::with_capacity(lines.len());
    let mut number = 0;
    while let Some(&line) = lines.get(number) {
        let closing = if line == structure {
            "}"
        } else if line.starts_with("const _: () = {") {
            "};"
        } else {
            ""
        };
        let end = (!closing.is_empty())
            .then(|| {
                lines[number..]
                    .iter()
                    .position(|candidate| *candidate == closing)
            })
            .flatten()
            .map(|offset| number + offset);
        match end {
            Some(end)
                if lines[number..=end]
                    .iter()
                    .any(|line| line.contains(VA_LIST_TAG)) =>
            {
                while kept
                    .last()
                    .is_some_and(|above| above.trim_start().starts_with("#["))
                {
                    kept.pop();
                }
                number = end + 1;
            }
            None if line == structure => {
                return Err(Unannotated::VaList {
                    line: line.to_owned(),
                });
            }
            _ => {
                kept.push(line);
                number += 1;
            }
        }
    }
    let aliases = va_list_aliases(&kept);
    kept.retain(|line| alias(line).is_none_or(|(name, _)| !aliases.contains(name)));
    let text = kept.join("\n").replace(VA_LIST_PARAMETER, VA_LIST);
    let named = |line: &str| {
        line.contains(VA_LIST_TAG)
            || line
                .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
                .any(|word| aliases.contains(word))
    };
    match text.lines().find(|line| named(line)) {
        Some(line) => Err(Unannotated::VaList {
            line: line.trim().to_owned(),
        }),
        None => Ok(text),
    }
}

/// The name and the type of a type alias bindgen writes on one line,
/// `pub type va_list = __builtin_va_list;`; none for any other line.
fn alias(line: &str) -> Option<(&str, &str)> {
    line.strip_prefix("pub type ")?
        .strip_suffix(';')?
        .split_once(" = ")
}

/// The aliases of C's `va_list` among `lines`: the compiler's
/// `__builtin_va_list`, an array of one `__va_list_tag`, and every alias of
/// an alias of it (`va_list`, `__gnuc_va_list`). A parameter of any of
/// them is a pointer to its `__va_list_tag` in bindgen's output, so each
/// goes with the structure.
fn va_list_aliases(lines: &[&str]) -> std::collections::BTreeSet<String> {
    let array = format!("[{VA_LIST_TAG}; 1usize]");
    let mut aliases = std::collections::BTreeSet::new();
    loop {
        let found: Vec<String> = lines
            .iter()
            .filter_map(|line| alias(line))
            .filter(|(name, value)| {
                !aliases.contains(*name) && (*value == array || aliases.contains(*value))
            })
            .map(|(name, _)| name.to_owned())
            .collect();
        if found.is_empty() {
            return aliases;
        }
        aliases.extend(found);
    }
}

/// What the function declared from `lines`' first takes that only
/// `unsafe` can be trusted with, as its declaration up to its `;` says it:
/// a pointer, a callback, a variadic argument or a `va_list`, or a handle
/// integer of `newtypes`; none where it takes nothing of these.
fn taken(lines: &[&str], newtypes: &std::collections::BTreeSet<String>) -> Option<String> {
    let end = lines
        .iter()
        .position(|line| line.trim_end().ends_with(';'))
        .unwrap_or(lines.len().saturating_sub(1));
    let declaration = lines[..=end.min(lines.len().saturating_sub(1))].join(" ");
    let signature = declaration.split_once('(').map_or("", |(_, rest)| rest);
    let marks = [
        ("*mut ", "a pointer"),
        ("*const ", "a pointer"),
        ("extern \"C\" fn", "a callback"),
        ("...", "a variadic argument"),
        ("VaList", "a va_list"),
    ];
    marks
        .iter()
        .find(|(mark, _)| signature.contains(mark))
        .map(|(_, what)| (*what).to_owned())
        .or_else(|| {
            signature
                .split(|character: char| !(character == '_' || character.is_ascii_alphanumeric()))
                .find(|word| newtypes.contains(*word))
                .map(|handle| format!("the handle {handle}"))
        })
}

/// What the tools said of a binding's headers: bindgen's output, clang's
/// index of the declarations and its macro definitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Said<'a> {
    /// bindgen's output.
    pub body: &'a str,
    /// `c-index-test -index-file bindings.h`'s output.
    pub index: &'a str,
    /// `clang -E -dD bindings.h`'s output.
    pub defines: &'a str,
}

/// A callback's field that bindgen wrote over two lines, `previous` its
/// name alone (`pub clear:`) and `line` its type
/// (`::core::option::Option<unsafe extern "C" fn(...) -> c_int>,`), laid
/// open inside the type's brackets: the field's name with the bracket that
/// opens, the callback's type a level deeper, and the bracket that closes
/// at the field's depth -- so that the callback's comment can stand
/// directly above its `unsafe`, where rustfmt keeps it. None for any other
/// line.
fn callback_opened(previous: Option<&str>, line: &str) -> Option<[String; 3]> {
    let name = previous?;
    let typed = line.trim_start();
    let at = typed.find(CALLBACK)?;
    let (opener, callback) = typed.split_at(at);
    if !(name.trim_end().ends_with(':') && opener.ends_with('<')) {
        return None;
    }
    let inner = callback.strip_suffix(">,")?;
    let depth = &name[..name.len() - name.trim_start().len()];
    Some([
        format!("{} {opener}", name.trim_end()),
        format!("{depth}    {inner},"),
        format!("{depth}>,"),
    ])
}

/// The binding's file before rustfmt: `header`, then bindgen's output with
/// every change of this module's made, `said` saying where each C name is
/// under `directories`, `list` what each line of `bindings.list` marks,
/// and `safety` the link attributes and `SAFETY:` comment of the binding's
/// one block of foreign declarations.
///
/// # Errors
///
/// [`Unannotated`], for a construct none of the steps places.
pub fn annotated(
    binding: &Binding,
    directories: &Directories,
    said: &Said<'_>,
    header: &str,
    safety: &str,
    list: &List,
) -> Result<String, Unannotated> {
    let body = va_listed(said.body)?;
    let lines: Vec<&str> = body.split('\n').collect();
    let places = Places::of(said.index, said.defines, &lines, directories);
    let callback = format!(
        "// SAFETY: {}: a function {} calls back, typed as its header declares it.",
        binding.precondition, binding.library
    );
    let mut out: Vec<String> = Vec::with_capacity(lines.len() * 2);
    let mut pending: Vec<String> = Vec::new();
    let mut safe: Vec<&str> = Vec::new();
    let mut number = 0;
    while let Some(original) = lines.get(number) {
        let mut line = renamed(binding, original)?;
        let stripped = line.trim();
        if stripped == LAYOUT_ALLOW {
            let start = number + 1;
            let opened = lines
                .get(start)
                .is_some_and(|next| next.starts_with("const _: () = {"));
            let end = lines[start..]
                .iter()
                .position(|candidate| *candidate == "};")
                .map(|offset| start + offset)
                .filter(|_| opened)
                .ok_or_else(|| Unannotated::Allowed {
                    line: lines.get(start).copied().unwrap_or_default().to_owned(),
                })?;
            out.extend(assertion_expect(&lines[start..=end].join("\n")));
            out.extend(lines[start..=end].iter().map(|line| (*line).to_owned()));
            number = end + 1;
            continue;
        }
        if stripped.starts_with("#[allow") {
            return Err(Unannotated::Allowed {
                line: stripped.to_owned(),
            });
        }
        if let Some(rest) = stripped.strip_prefix("pub enum ") {
            return Err(Unannotated::Enumeration {
                name: identifier(rest).to_owned(),
            });
        }
        if stripped.starts_with("#[derive(") {
            line = derived(&line)?;
        }
        if line.trim().starts_with("#[") {
            pending.push(line);
            number += 1;
            continue;
        }
        if let Some((indent, kind, name)) = item(&line) {
            out.push(format!("{indent}/// {}", places.doc(binding, kind, name)?));
            if let ("fn", Some((symbol, id))) = (kind, list.safe.get_key_value(name)) {
                if let Some(taken) = taken(&lines[number..], &list.newtypes) {
                    return Err(Unannotated::Unsafe {
                        symbol: symbol.clone(),
                        taken,
                    });
                }
                out.push(format!(
                    "{indent}///\n{indent}/// Declared safe ({id}, its line in `bindings.list`): it \
                     takes and\n{indent}/// answers no pointer, callback or handle, takes no \
                     variadic argument\n{indent}/// and touches no state."
                ));
                line = line.replacen("pub fn ", "pub safe fn ", 1);
                safe.push(symbol);
            }
        }
        out.append(&mut pending);
        if let Some(opened) = callback_opened(out.last().map(String::as_str), &line) {
            let [field, inner, closed] = opened;
            out.pop();
            let indent = &inner[..inner.len() - inner.trim_start().len()];
            out.extend([field, format!("{indent}{callback}"), inner, closed]);
            number += 1;
            continue;
        }
        if line.contains(CALLBACK) {
            let indent = &line[..line.len() - line.trim_start().len()];
            out.push(format!("{indent}{callback}"));
        }
        out.push(line);
        number += 1;
    }
    if !pending.is_empty() {
        return Err(Unannotated::Unattached {
            attributes: pending,
        });
    }
    if let Some(symbol) = list
        .safe
        .keys()
        .find(|symbol| !safe.contains(&symbol.as_str()))
    {
        return Err(Unannotated::Unfunctioned {
            symbol: symbol.clone(),
        });
    }
    with_safety(binding, header, safety, &out.join("\n"))
}

/// `text`, the binding's declarations annotated, after `header`, with
/// `safety` said once: before its one block of foreign declarations, or,
/// for a plugin interface, which links nothing and declares no function,
/// before the declarations.
///
/// # Errors
///
/// [`Unannotated::Blocks`] for a library's binding with no block of
/// foreign declarations or more than one; [`Unannotated::Linked`] for a
/// plugin interface's with any.
fn with_safety(
    binding: &Binding,
    header: &str,
    safety: &str,
    text: &str,
) -> Result<String, Unannotated> {
    let count = text.matches(EXTERN_BLOCK).count();
    if let Source::Interface { .. } = binding.source {
        return if count == 0 {
            Ok(format!("{header}{safety}{text}"))
        } else {
            Err(Unannotated::Linked { count })
        };
    }
    if count != 1 {
        return Err(Unannotated::Blocks { count });
    }
    Ok(format!(
        "{header}{}",
        text.replacen(EXTERN_BLOCK, &format!("{safety}{EXTERN_BLOCK}"), 1)
    ))
}

/// The versions of the tools that made a binding, as each names itself,
/// which its header records beside bindgen's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    /// LLVM's version, of the libclang bindgen loads: `19.1.7`.
    pub libclang: String,
    /// rustfmt's own version line after its name: `1.8.0-stable
    /// (ded5c06cf2 2025-08-04)`.
    pub rustfmt: String,
}

/// The lines a binding's `src/raw/ffi.rs` starts with: the `licence` its
/// crate is offered under ([`super::generator::offered`]), what generated
/// it, with which tools as `made` names them, from what and how, over the
/// `headers` its source says -- a package's version, or a sysroot's
/// component, its release and its pin's SHA-256 --, and the module's
/// `//!`. No line names a path of the machine that generated it: the
/// sysroot is named by its variable ([`super::generator::SYSROOT`]).
#[must_use]
pub fn header(
    binding: &Binding,
    headers: &Headers,
    made: &Made,
    list: &List,
    licence: &str,
) -> String {
    let release = match binding.source {
        Source::Package { release, .. } | Source::Interface { release, .. } => release.to_owned(),
        Source::Sysroot { .. } => format!("{} {}", binding.library, headers.version),
    };
    let mut lines = vec![
        format!("// SPDX-License-Identifier: {licence}"),
        "//".to_owned(),
        format!(
            "// Generated by bindgen {} from {release}'s headers,",
            super::generator::BINDGEN,
        ),
        format!("// {},", binding.licence),
        format!(
            "// with libclang {} and rustfmt {},",
            made.libclang, made.rustfmt
        ),
    ];
    lines.extend(source(binding, headers));
    let clang = super::generator::arguments(binding, super::generator::SYSROOT);
    lines.extend(command(binding, &clang, list));
    lines.extend(steps(binding, !clang.is_empty()));
    // The origin CONTRIBUTING section 5d rule 47 asks each file of an
    // adopted crate to state first: declarations generated from a C
    // library's headers are atomos's own.
    lines.extend([
        String::new(),
        "//! atomos's own.".to_owned(),
        "//!".to_owned(),
        format!(
            "//! {}'s C interface as the safe layer calls it: the declarations of",
            binding.library
        ),
        "//! exactly the symbols of `bindings.list`, generated (see the header).".to_owned(),
        String::new(),
        String::new(),
    ]);
    lines.join("\n")
}

/// The header's lines naming the headers a binding is generated from, as
/// its source says them: a package and its version, or a component of the
/// sysroot, its release, its directories and its pin's SHA-256.
fn source(binding: &Binding, headers: &Headers) -> Vec<String> {
    match binding.source {
        Source::Package {
            package,
            headers: directory,
            ..
        }
        | Source::Interface {
            package,
            headers: directory,
            ..
        } => vec![
            "// from the headers this package installs:".to_owned(),
            format!("// {package} {}, {directory}", headers.version),
        ],
        Source::Sysroot { component, include } => vec![
            "// from the headers this component of the project's sysroot lays, held".to_owned(),
            "// to its pin by atomos-sysroot, and its pin's SHA-256:".to_owned(),
            format!("// {component} {}, {}", headers.version, include.join(" ")),
            format!("// {}", headers.pin.as_deref().unwrap_or_default()),
        ],
    }
}

/// The header's lines saying what the generator runs: bindgen with the
/// binding's options for `list`, its patterns said in words, and, after
/// `--`, `clang`, the arguments the headers are read with.
fn command(binding: &Binding, clang: &[String], list: &List) -> Vec<String> {
    let mut lines = vec![
        "//".to_owned(),
        "// Do not edit: change bindings.list or bindings.h and run".to_owned(),
        format!(
            "// `cargo xtask build binding {}` (atomos-ci's binding), which does",
            binding.name()
        ),
        "// all that follows. In this crate's directory, it runs".to_owned(),
        "//".to_owned(),
        "//   LIBCLANG_PATH=/usr/lib/llvm-19/lib bindgen bindings.h \\".to_owned(),
    ];
    let mut shown: Vec<String> = super::generator::options(binding, &Patterns::shown(list))
        .iter()
        .map(|option| option.join(" "))
        .collect();
    if !clang.is_empty() {
        shown.push("--".to_owned());
        shown.extend(clang.iter().cloned());
    }
    let final_at = shown.len().saturating_sub(1);
    lines.extend(shown.iter().enumerate().map(|(at, option)| {
        let more = if at == final_at { "" } else { " \\" };
        format!("//     {option}{more}")
    }));
    lines
}

/// The header's lines saying the changes the generator makes to bindgen's
/// output, step 2's programs said with the arguments after bindgen's `--`
/// where `argued`.
fn steps(binding: &Binding, argued: bool) -> Vec<String> {
    let mut lines = vec!["//".to_owned()];
    lines.extend(
        [
            "and makes the changes to bindgen's output that are all this file holds",
            "beyond it, then runs `rustfmt --edition 2024` on the result:",
            "",
            "1. these lines above its first;",
            "2. above every item one `///` naming the C declaration and the header",
            "   that holds it, as `c-index-test -index-file bindings.h` places a",
            "   declaration (a definition before a mere declaration; an opaque struct",
            "   where the typedef naming it is) and `clang -E -dD bindings.h` a macro;",
        ]
        .map(|line| format!("// {line}").trim_end().to_owned()),
    );
    if argued {
        lines.push("//    each of the two with the arguments after bindgen's `--`;".to_owned());
    }
    lines.extend(
        [
            "3. the attribute bindgen writes on a layout assertion, an `allow` of",
            "   clippy's unnecessary_operation and identity_op, becomes an `expect`",
            "   of identity_op alone, with its reason, where the assertion subtracts",
            "   `0usize`, and goes where it does not;",
            "4. a C parameter named `e` or `err` is named by its type:",
        ]
        .map(|line| format!("// {line}")),
    );
    if binding.renamed.is_empty() {
        lines.push("//    none in this binding;".to_owned());
    }
    lines.extend(
        binding
            .renamed
            .iter()
            .map(|(kind, name)| format!("//    `{name}` for `{kind}`;")),
    );
    let linked: &[&str] = match binding.source {
        Source::Package { .. } => &[
            "6. directly above its one `unsafe extern \"C\"` block, the link attributes",
            "   and the `SAFETY:` comment of `generate/safety.txt`, and, directly",
            "   above each callback's `unsafe extern \"C\" fn` type, the line",
        ],
        Source::Interface { .. } => &[
            "6. no block of foreign declarations -- nothing is linked: the plugins",
            "   that implement the interface are loaded at run time from the path the",
            "   image fixes --; below these lines the `SAFETY:` comment of",
            "   `generate/safety.txt`, and, directly above each callback's",
            "   `unsafe extern \"C\" fn` type, the line",
        ],
        Source::Sysroot { .. } => &[
            "6. directly above its one `unsafe extern \"C\"` block, the `SAFETY:`",
            "   comment of `generate/safety.txt` and no link attribute -- the crate's",
            "   build script links the libraries from the sysroot, through",
            "   `atomos_sysroot::link` --, and, directly above each callback's",
            "   `unsafe extern \"C\" fn` type, the line",
        ],
    };
    lines.push(
        "// 5. each derive's traits in std's documented order (section 5d rule 24);".to_owned(),
    );
    lines.extend(linked.iter().map(|line| format!("// {line}")));
    lines.push(format!(
        "//    `// SAFETY: {}: a function {} calls back, typed as its header",
        binding.precondition, binding.library
    ));
    lines.push("//    declares it.`;".to_owned());
    lines.extend(
        [
            "7. a `va_list`, which bindgen declares a pointer to `__va_list_tag`, is",
            "   `::core::ffi::VaList<'_>`, and `__va_list_tag` goes with its layout",
            "   assertion and its aliases (`va_list`, `__builtin_va_list`);",
            "8. a function bindings.list marks `safe` is declared `safe fn`, its",
            "   `///` naming the precondition its line names.",
        ]
        .map(|line| format!("// {line}")),
    );
    lines
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use proptest::strategy::Strategy as _;

    use super::{
        Directories, Made, Places, Said, Unannotated, annotated, callback_opened, declared,
        defined, derived, header, item, renamed, va_listed,
    };
    use crate::binding::generator::List;
    use crate::binding::{BINDINGS, Binding, Enumerators, Headers, Macros, Source};

    /// OpenSSL's binding: renames, opaque types.
    const OPENSSL: Binding = BINDINGS[0];

    /// Linux-PAM's binding: neither.
    const PAM: Binding = BINDINGS[1];

    /// A binding of a component's headers of the sysroot, as OpenZFS's
    /// is: two directories of its own, a macro, its enumerations' constants
    /// by their own names, no link attribute.
    const LAID: Binding = Binding {
        path: "crates/atomos-z",
        library: "Z",
        licence: "under the Z licence",
        source: Source::Sysroot {
            component: "z",
            include: &["usr/include/libz", "usr/include/libspl"],
        },
        defines: &["_GNU_SOURCE"],
        opaque: &[],
        renamed: &[],
        enumerators: Enumerators::Unprefixed,
        macros: Macros::Unsigned,
        precondition: "Z-1",
    };

    /// Where the tests' sysroot is.
    const SYSROOT: &str = "/work/target/sysroot";

    /// The directories of a package's binding.
    fn system(binding: &Binding) -> Directories {
        Directories::of(binding, Path::new("/"))
    }

    /// A line of `c-index-test -index-file`, as it writes one.
    fn indexed(name: &str, location: &str, definition: bool) -> String {
        format!(
            "[indexDeclaration]: kind: struct | name: {name} | USR: c:@S@{name} | lang: C | \
             loc: {location} | semantic-container: [TU] | isRedecl: 0 | isDef: {} | \
             isContainer: 0 | isImplicit: 0",
            u8::from(definition)
        )
    }

    /// The headers of the tests' bindings: where each name is.
    fn index() -> String {
        [
            indexed("pam_end", "/usr/include/security/pam_appl.h:33:12", false),
            indexed(
                "pam_message",
                "/usr/include/security/_pam_types.h:250:8",
                false,
            ),
            indexed(
                "pam_message",
                "/usr/include/security/_pam_types.h:251:8",
                true,
            ),
            indexed(
                "pam_message",
                "/usr/include/security/_pam_types.h:252:8",
                false,
            ),
            indexed(
                "pam_handle_t",
                "/usr/include/security/_pam_types.h:18:27",
                false,
            ),
            indexed(
                "__time_t",
                "/usr/include/x86_64-linux-gnu/bits/types.h:160:26",
                false,
            ),
            indexed(
                "point_conversion_form_t",
                "/usr/include/openssl/ec.h:30:3",
                true,
            ),
            indexed(
                "POINT_CONVERSION_UNCOMPRESSED",
                "/usr/include/openssl/ec.h:26:5",
                true,
            ),
            indexed("asn1_type_st", "/usr/include/openssl/asn1.h:530:8", true),
            indexed(
                "GENERAL_NAME_st",
                "/usr/include/openssl/x509v3.h:140:16",
                true,
            ),
            indexed("d", "/usr/include/openssl/x509v3.h:150:7", true),
            indexed("bio_st", "/usr/include/openssl/types.h:80:16", false),
            indexed("elsewhere", "/opt/include/elsewhere.h:1:1", false),
            // Lines the reading passes over: another kind of line, a
            // nameless tag, a declaration without its place.
            "[indexEntityReference]: kind: struct | name: pam_conv | loc: /x.h:1:1".to_owned(),
            indexed("<anon-tag>", "/usr/include/openssl/asn1.h:531:5", true),
            "[indexDeclaration]: kind: struct | name: unplaced | isDef: 1".to_owned(),
            "[indexDeclaration]: kind: struct | name:  | loc: /usr/include/a.h:1:1".to_owned(),
            "[indexDeclaration]: kind: struct | name: noplace | loc: ".to_owned(),
        ]
        .join("\n")
    }

    /// `clang -E -dD`'s definitions of the tests' macros.
    const DEFINES: &str = "# 1 \"<built-in>\" 1\n\
                           #define __STDC__ 1\n\
                           # 1 \"/usr/include/security/_pam_types.h\" 1\n\
                           #define PAM_SUCCESS 0\n\
                           #define 9WRONG 1\n\
                           # x \"/usr/include/notamarker.h\"\n\
                           # 7 \"\"\n\
                           #define PAM_BUF_ERR 5\n\
                           # 2 \"/usr/include/x86_64-linux-gnu/bits/wordsize.h\" 2\n\
                           #define __WORDSIZE 64\n";

    /// Verifies: REQ-CI-640. Technique: equivalence partitioning, a case
    /// for each way the index says a name and each way the definitions
    /// say a macro. Oracle: `c-index-test`'s and `clang -E -dD`'s formats
    /// (a definition before a mere declaration, the first otherwise; a
    /// macro under the header its last line marker names, where that is a
    /// path).
    #[test]
    fn the_index_and_the_definitions_place_each_name_in_its_header() {
        let declared = declared(&index());
        assert_eq!(
            declared["pam_message"],
            ("/usr/include/security/_pam_types.h".to_owned(), true),
            "the definition before the declarations around it"
        );
        assert_eq!(
            declared["pam_end"],
            ("/usr/include/security/pam_appl.h".to_owned(), false)
        );
        for skipped in ["<anon-tag>", "unplaced", "", "noplace", "pam_conv"] {
            assert!(!declared.contains_key(skipped), "{skipped}");
        }
        let defined = defined(DEFINES);
        assert_eq!(
            defined.keys().collect::<Vec<_>>(),
            ["PAM_BUF_ERR", "PAM_SUCCESS", "__WORDSIZE"],
            "a built-in's, a macro of no name, and none before a marker: {defined:?}"
        );
        assert_eq!(defined["PAM_BUF_ERR"], "/usr/include/security/_pam_types.h");
        assert_eq!(
            defined["__WORDSIZE"],
            "/usr/include/x86_64-linux-gnu/bits/wordsize.h"
        );
    }

    /// Verifies: REQ-CI-640. Technique: equivalence partitioning, a case
    /// for each sentence a `///` line is. Oracle: the header's step 2.
    #[test]
    fn every_item_is_said_with_the_declaration_and_the_header_that_hold_it() {
        let lines = [
            "pub struct pam_handle {",
            "    _unused: [u8; 0],",
            "}",
            "pub type pam_handle_t = pam_handle;",
            "pub type pam_handle_t = other;",
            "pub union bio_st {",
            "    _unused: [u8; 0],",
            "}",
            "pub struct lost {",
            "    _unused: [u8; 0],",
            "}",
            "pub struct pam_message {",
        ];
        let said = |binding: &Binding, kind: &str, name: &str| {
            Places::of(&index(), DEFINES, &lines, &system(binding)).doc(binding, kind, name)
        };
        let cases = [
            (
                PAM,
                "fn",
                "pam_end",
                "Linux-PAM's `pam_end`, declared in `<security/pam_appl.h>`.",
            ),
            (
                PAM,
                "struct",
                "pam_message",
                "Linux-PAM's `pam_message`, defined in `<security/_pam_types.h>`.",
            ),
            (
                PAM,
                "type",
                "pam_message",
                "Linux-PAM's `pam_message`, declared in `<security/_pam_types.h>`.",
            ),
            (
                PAM,
                "type",
                "__time_t",
                "The C library's `__time_t`, declared in `<bits/types.h>`.",
            ),
            (
                PAM,
                "const",
                "PAM_SUCCESS",
                "Linux-PAM's `PAM_SUCCESS`, defined in `<security/_pam_types.h>`.",
            ),
            (
                OPENSSL,
                "const",
                "point_conversion_form_t_POINT_CONVERSION_UNCOMPRESSED",
                "OpenSSL's `POINT_CONVERSION_UNCOMPRESSED`, an enumerator of \
                 `point_conversion_form_t`, defined in `<openssl/ec.h>`.",
            ),
            (
                PAM,
                "struct",
                "pam_handle",
                "Linux-PAM's `struct pam_handle`, declared (opaque) in \
                 `<security/_pam_types.h>`.",
            ),
            (
                OPENSSL,
                "union",
                "bio_st",
                "OpenSSL's `struct bio_st`, declared (opaque) in `<openssl/types.h>`.",
            ),
            (
                OPENSSL,
                "struct",
                "__BindgenOpaqueArray8",
                "bindgen's own: the storage of an opaque C type, `T` aligned to 8 bytes.",
            ),
            (
                OPENSSL,
                "union",
                "asn1_type_st__bindgen_ty_1",
                "The anonymous union inside OpenSSL's `asn1_type_st`, defined in \
                 `<openssl/asn1.h>`.",
            ),
            (
                OPENSSL,
                "union",
                "GENERAL_NAME_st_d",
                "The union `d` inside OpenSSL's `GENERAL_NAME_st`, defined in \
                 `<openssl/x509v3.h>`.",
            ),
        ];
        for (binding, kind, name, expected) in cases {
            assert_eq!(
                said(&binding, kind, name).as_deref(),
                Ok(expected),
                "{name}"
            );
        }
    }

    /// Verifies: REQ-CI-640. Technique: error guessing, a case for each way
    /// a name is placed nowhere. Oracle: the header's step 2 and the
    /// module's rule that nothing is written the changes do not account
    /// for.
    #[test]
    fn an_item_no_header_places_is_refused_by_name() {
        let lines = ["pub struct lost {", "    _unused: [u8; 0],", "}"];
        let places = Places::of(&index(), DEFINES, &lines, &system(&PAM));
        let said = |kind: &str, name: &str| places.doc(&PAM, kind, name);
        for (kind, name) in [
            ("const", "PAM_NOWHERE"),
            ("struct", "lost"),
            ("struct", "nowhere"),
            ("union", "asn1_type_st__bindgen_ty_"),
            ("union", "asn1_type_st__bindgen_ty_1x"),
            ("union", "unknown__bindgen_ty_1"),
        ] {
            assert_eq!(
                said(kind, name),
                Err(Unannotated::Unplaced {
                    kind: kind.to_owned(),
                    name: name.to_owned(),
                }),
                "{name}"
            );
        }
        assert_eq!(
            said("struct", "elsewhere"),
            Err(Unannotated::Outside {
                path: "/opt/include/elsewhere.h".to_owned()
            })
        );
        assert_eq!(
            system(&PAM)
                .include("/usr/include/x86_64-linux-gnu/bits/types.h")
                .as_deref(),
            Ok("<bits/types.h>")
        );
    }

    /// Verifies: REQ-CI-640. Technique: equivalence partitioning, a
    /// header of each directory, and boundary values (a directory's own
    /// path, a sibling sharing its prefix, a sysroot named with a closing
    /// slash). Oracle: the header's step 2 and clang's search order --
    /// the sysroot's directories, as the binding names them, before the
    /// system's; the library's own headers its directories alone.
    #[test]
    fn a_header_is_named_from_the_first_directory_that_holds_it_and_owned_by_its_library() {
        let pam = system(&PAM);
        assert_eq!(
            pam.owner("Linux-PAM", "/usr/include/security/pam_appl.h"),
            "Linux-PAM's"
        );
        for other in [
            "/usr/include/securityx/a.h",
            "/usr/include/security",
            "/usr/include/stdio.h",
        ] {
            assert_eq!(pam.owner("Linux-PAM", other), "The C library's", "{other}");
        }
        let laid = Directories::of(&LAID, Path::new(SYSROOT));
        assert_eq!(
            laid,
            Directories::of(&LAID, Path::new("/work/target/sysroot/"))
        );
        for (path, owner, included) in [
            (
                "/work/target/sysroot/usr/include/libz/sys/fs/z.h",
                "Z's",
                "<sys/fs/z.h>",
            ),
            (
                "/work/target/sysroot/usr/include/libspl/sys/types.h",
                "Z's",
                "<sys/types.h>",
            ),
            ("/usr/include/stdlib.h", "The C library's", "<stdlib.h>"),
            (
                "/usr/include/x86_64-linux-gnu/bits/types.h",
                "The C library's",
                "<bits/types.h>",
            ),
        ] {
            assert_eq!(laid.owner("Z", path), owner, "{path}");
            assert_eq!(laid.include(path).as_deref(), Ok(included), "{path}");
        }
        for outside in [
            "/work/target/sysroot/usr/include/libzx/z.h",
            "/work/target/sysroot/usr/include/libz",
            "/opt/z.h",
        ] {
            assert_eq!(
                laid.include(outside).map_err(|error| error.to_string()),
                Err(format!(
                    "{outside} is outside every directory a header is included from"
                )),
                "{outside}"
            );
        }
    }

    /// Verifies: REQ-CI-640. Technique: equivalence partitioning, a
    /// constant of each kind under its own name. Oracle: the header's step
    /// 2 and bindgen's `--no-prepend-enum-name` -- an enumerator under its
    /// own C name is said with the enumeration its type names; a macro
    /// stays a macro; a constant the index does not declare, or whose type
    /// names nothing, is placed nowhere.
    #[test]
    fn an_enumerator_under_its_own_name_is_said_with_its_enumeration() {
        let index = [
            indexed(
                "Z_TYPE_FILESYSTEM",
                "/work/target/sysroot/usr/include/libz/sys/fs/z.h:60:2",
                true,
            ),
            indexed(
                "Z_UNTYPED",
                "/work/target/sysroot/usr/include/libz/sys/fs/z.h:61:2",
                true,
            ),
            indexed(
                "B_TRUE",
                "/work/target/sysroot/usr/include/libspl/sys/stdtypes.h:30:2",
                true,
            ),
            indexed(
                "Z_ANY",
                "/work/target/sysroot/usr/include/libz/sys/fs/z.h:70:2",
                true,
            ),
        ]
        .join("\n");
        let defines = "# 1 \"/work/target/sysroot/usr/include/libz/libz.h\" 1\n\
                       #define Z_IMPORT_NORMAL 0\n";
        let lines = [
            "pub const Z_TYPE_FILESYSTEM: z_type_t = 1;",
            "    pub const B_TRUE: boolean_t = 1;",
            "pub const Z_IMPORT_NORMAL: u32 = 0;",
            "pub const Z_UNTYPED: ::std::os::raw::c_uint = 2;",
            "pub const Z_UNDECLARED: z_type_t = 3;",
            "pub const Z_ANY: _bindgen_ty_1 = 4;",
        ];
        let directories = Directories::of(&LAID, Path::new(SYSROOT));
        let places = Places::of(&index, defines, &lines, &directories);
        let said = |name: &str| places.doc(&LAID, "const", name);
        assert_eq!(
            said("Z_TYPE_FILESYSTEM").as_deref(),
            Ok("Z's `Z_TYPE_FILESYSTEM`, an enumerator of `z_type_t`, defined in `<sys/fs/z.h>`.")
        );
        assert_eq!(
            said("B_TRUE").as_deref(),
            Ok("Z's `B_TRUE`, an enumerator of `boolean_t`, defined in `<sys/stdtypes.h>`.")
        );
        assert_eq!(
            said("Z_IMPORT_NORMAL").as_deref(),
            Ok("Z's `Z_IMPORT_NORMAL`, defined in `<libz.h>`.")
        );
        assert_eq!(
            said("Z_ANY").as_deref(),
            Ok(
                "Z's `Z_ANY`, an enumerator of an anonymous enumeration, defined in `<sys/fs/z.h>`."
            ),
            "bindgen's name of an enumeration C leaves unnamed"
        );
        for unplaced in ["Z_UNTYPED", "Z_UNDECLARED"] {
            assert_eq!(
                said(unplaced),
                Err(Unannotated::Unplaced {
                    kind: "const".to_owned(),
                    name: unplaced.to_owned(),
                }),
                "{unplaced}"
            );
        }
    }

    /// Verifies: REQ-CI-640. Technique: equivalence partitioning and
    /// boundary values (a name at the start of a line, after an identifier's
    /// character, a type behind pointers, no type at all). Oracle: the
    /// header's step 4 and bindgen's parameter syntax.
    #[test]
    fn a_parameter_of_a_one_letter_or_short_name_is_named_by_its_type() {
        assert_eq!(
            renamed(
                &OPENSSL,
                "pub fn f(e: *mut ENGINE, err: ::core::ffi::c_ulong, n: *const *mut BIGNUM);"
            )
            .as_deref(),
            Ok("pub fn f(engine: *mut ENGINE, code: ::core::ffi::c_ulong, n: *const *mut BIGNUM);")
        );
        assert_eq!(
            renamed(&OPENSSL, "e: *const *mut BIGNUM").as_deref(),
            Ok("exponent: *const *mut BIGNUM")
        );
        for unchanged in [
            "pub fn g(the_e: *mut ENGINE, kerr: c_int) -> c_int;",
            "e: 1",
            "err: *mut ",
            "e:",
        ] {
            assert_eq!(renamed(&OPENSSL, unchanged).as_deref(), Ok(unchanged));
        }
        assert_eq!(
            renamed(&PAM, "fn h(e: c_int)"),
            Err(Unannotated::Unnamed {
                parameter: "e".to_owned(),
                kind: "c_int".to_owned(),
            })
        );
    }

    /// Verifies: REQ-CI-640. Technique: equivalence partitioning. Oracle:
    /// §5d rule 24 (std's documented order) and bindgen's item syntax.
    #[test]
    fn derives_follow_std_s_order_and_items_are_read_as_bindgen_writes_them() {
        assert_eq!(
            derived("    #[derive(Copy, Debug, Clone)]").as_deref(),
            Ok("    #[derive(Debug, Clone, Copy)]")
        );
        assert_eq!(
            derived("#[derive(Clone, Serialize, Copy, Frob)]"),
            Err(Unannotated::Underived {
                traits: vec!["Serialize".to_owned(), "Frob".to_owned()],
            })
        );
        assert_eq!(
            item("    pub static mut X: i32;"),
            Some(("    ", "static", "X"))
        );
        assert_eq!(item("pub static Y: i32;"), Some(("", "static", "Y")));
        assert_eq!(item("pub type T = U;"), Some(("", "type", "T")));
        for none in [
            "pub fn 9x();",
            "pub enum E {",
            "pubfn f();",
            "fn f();",
            "pub msg: c_int,",
        ] {
            assert_eq!(item(none), None, "{none}");
        }
    }

    /// What `annotated` writes for the tests' body, before rustfmt.
    const BODY: &str = "#[repr(C)]\n\
                        #[derive(Debug, Copy, Clone)]\n\
                        pub struct pam_handle {\n\
                        \x20   _unused: [u8; 0],\n\
                        }\n\
                        pub type pam_handle_t = pam_handle;\n\
                        pub struct pam_conv {\n\
                        \x20   pub conv: ::std::option::Option<\n\
                        \x20       unsafe extern \"C\" fn(num_msg: ::std::os::raw::c_int) -> ::std::os::raw::c_int,\n\
                        \x20   >,\n\
                        }\n\
                        pub const PAM_SUCCESS: i32 = 0;\n\
                        #[allow(clippy::unnecessary_operation, clippy::identity_op)]\n\
                        const _: () = {\n\
                        \x20   [\"Size of pam_conv\"][::std::mem::size_of::<pam_conv>() - 16usize];\n\
                        \x20   [\"Offset of field: pam_conv::conv\"][::std::mem::offset_of!(pam_conv, conv) - 0usize];\n\
                        };\n\
                        #[allow(clippy::unnecessary_operation, clippy::identity_op)]\n\
                        const _: () = {\n\
                        \x20   [\"Size of pam_handle\"][::std::mem::size_of::<pam_handle>() - 8usize];\n\
                        };\n\
                        unsafe extern \"C\" {\n\
                        \x20   pub fn pam_end(pamh: *mut pam_handle_t) -> ::std::os::raw::c_int;\n\
                        }\n";

    /// Verifies: REQ-CI-640. Technique: a worked example holding every
    /// change at once. Oracle: the module's specification, steps 1 to 6,
    /// written out by hand.
    #[test]
    fn bindgen_s_output_is_made_the_binding_by_the_six_changes() {
        let index = [
            indexed(
                "pam_handle_t",
                "/usr/include/security/_pam_types.h:18:27",
                false,
            ),
            indexed("pam_conv", "/usr/include/security/_pam_types.h:286:8", true),
            indexed("pam_end", "/usr/include/security/pam_appl.h:33:12", false),
        ]
        .join("\n");
        let written = annotated(
            &PAM,
            &system(&PAM),
            &Said {
                body: BODY,
                index: &index,
                defines: DEFINES,
            },
            "HEADER\n",
            "SAFETY\n",
            &List::default(),
        );
        let expected = "HEADER\n\
             /// Linux-PAM's `struct pam_handle`, declared (opaque) in `<security/_pam_types.h>`.\n\
             #[repr(C)]\n\
             #[derive(Debug, Clone, Copy)]\n\
             pub struct pam_handle {\n\
             \x20   _unused: [u8; 0],\n\
             }\n\
             /// Linux-PAM's `pam_handle_t`, declared in `<security/_pam_types.h>`.\n\
             pub type pam_handle_t = pam_handle;\n\
             /// Linux-PAM's `pam_conv`, defined in `<security/_pam_types.h>`.\n\
             pub struct pam_conv {\n\
             \x20   pub conv: ::std::option::Option<\n\
             \x20       // SAFETY: PAM-6: a function Linux-PAM calls back, typed as its header declares it.\n\
             \x20       unsafe extern \"C\" fn(num_msg: ::std::os::raw::c_int) -> ::std::os::raw::c_int,\n\
             \x20   >,\n\
             }\n\
             /// Linux-PAM's `PAM_SUCCESS`, defined in `<security/_pam_types.h>`.\n\
             pub const PAM_SUCCESS: i32 = 0;\n\
             #[expect(clippy::identity_op, reason = \"bindgen's layout assertion of pam_conv: it \
             subtracts the expected offset 0 as it does every other, so that the index fails the \
             build on a mismatch\")]\n\
             const _: () = {\n\
             \x20   [\"Size of pam_conv\"][::std::mem::size_of::<pam_conv>() - 16usize];\n\
             \x20   [\"Offset of field: pam_conv::conv\"][::std::mem::offset_of!(pam_conv, conv) - 0usize];\n\
             };\n\
             const _: () = {\n\
             \x20   [\"Size of pam_handle\"][::std::mem::size_of::<pam_handle>() - 8usize];\n\
             };\n\
             SAFETY\n\
             unsafe extern \"C\" {\n\
             \x20   /// Linux-PAM's `pam_end`, declared in `<security/pam_appl.h>`.\n\
             \x20   pub fn pam_end(pamh: *mut pam_handle_t) -> ::std::os::raw::c_int;\n\
             }\n";
        assert_eq!(written.as_deref(), Ok(expected));
    }

    /// Verifies: REQ-CI-640. Technique: a worked example of a binding of
    /// the sysroot's. Oracle: the module's specification, steps 2 and 6,
    /// written out by hand -- each item said from the sysroot's
    /// directories, an enumerator under its own name with its enumeration,
    /// the name a typedef gives an enumeration taken in as it is, and the
    /// `SAFETY:` comment alone, no link attribute, directly above the one
    /// block.
    #[test]
    fn a_binding_of_the_sysroot_s_carries_its_safety_comment_and_no_link_attribute() {
        let index = [
            indexed(
                "z_error",
                "/work/target/sysroot/usr/include/libz/libz.h:40:6",
                true,
            ),
            indexed(
                "EZ_NOMEM",
                "/work/target/sysroot/usr/include/libz/libz.h:41:2",
                true,
            ),
            indexed(
                "z_init",
                "/work/target/sysroot/usr/include/libz/libz.h:90:12",
                false,
            ),
            indexed("free", "/usr/include/stdlib.h:687:13", false),
        ]
        .join("\n");
        let body = "pub type z_error = ::std::os::raw::c_uint;\n\
                    pub const EZ_NOMEM: z_error = 2000;\n\
                    pub use self::z_error as z_error_t;\n\
                    unsafe extern \"C\" {\n\
                    \x20   pub fn free(__ptr: *mut ::std::os::raw::c_void);\n\
                    \x20   pub fn z_init() -> z_error_t;\n\
                    }\n";
        let safety = "// SAFETY: Z-1: the declarations are Z's, from the sysroot.\n";
        let written = annotated(
            &LAID,
            &Directories::of(&LAID, Path::new(SYSROOT)),
            &Said {
                body,
                index: &index,
                defines: "",
            },
            "HEADER\n",
            safety,
            &List::default(),
        );
        let expected = "HEADER\n\
             /// Z's `z_error`, declared in `<libz.h>`.\n\
             pub type z_error = ::std::os::raw::c_uint;\n\
             /// Z's `EZ_NOMEM`, an enumerator of `z_error`, defined in `<libz.h>`.\n\
             pub const EZ_NOMEM: z_error = 2000;\n\
             pub use self::z_error as z_error_t;\n\
             // SAFETY: Z-1: the declarations are Z's, from the sysroot.\n\
             unsafe extern \"C\" {\n\
             \x20   /// The C library's `free`, declared in `<stdlib.h>`.\n\
             \x20   pub fn free(__ptr: *mut ::std::os::raw::c_void);\n\
             \x20   /// Z's `z_init`, declared in `<libz.h>`.\n\
             \x20   pub fn z_init() -> z_error_t;\n\
             }\n";
        assert_eq!(written.as_deref(), Ok(expected));
        assert!(!expected.contains("#[link("), "no link attribute");
    }

    /// Verifies: REQ-CI-640. Technique: a worked example of c-index-test's
    /// output for a declaration with a documentation comment, as it writes
    /// SPA's. Oracle: c-index-test 19's own output, read from SPA 1.4.2's
    /// `plugin.h` (its typedef of a plugin's entry point): the comment's
    /// tree on lines of their own, and the declaration's place after it.
    #[test]
    fn a_documented_declaration_is_placed_by_the_line_that_ends_its_comment() {
        let index = "[indexDeclaration]: kind: typedef | name: spa_enum_t | USR: c:@T@spa_enum_t | \
             lang: C | cursor: TypedefDecl=spa_enum_t:212:15 (Definition) RawComment=[/**] \
             FullCommentAsXML=[<Typedef>]\n\
             // CHECK:  CommentAST=[\n\
             // CHECK:    (CXComment_FullComment\n\
             // CHECK:       (CXComment_Text Text=[ the entry point]))] | loc: \
             /usr/include/spa-0.2/spa/support/plugin.h:212:15 | semantic-container: [TU] | \
             lexical-container: [TU] | isRedecl: 0 | isDef: 1 | isContainer: 0 | isImplicit: 0\n\
             [indexEntityReference]: kind: typedef | name: uint32_t | loc: /usr/include/stdint.h:26:20\n\
             // CHECK: a stray line with no place\n";
        let found = declared(index);
        assert_eq!(
            found.get("spa_enum_t"),
            Some(&("/usr/include/spa-0.2/spa/support/plugin.h".to_owned(), true))
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(declared("// CHECK: before any record | loc: /x.h:1:1\n").is_empty());
    }

    /// Verifies: REQ-CI-640. Technique: equivalence partitioning, a
    /// callback's field as bindgen writes it where its type fits the line
    /// after its name, against one it writes on its name's line or in its
    /// type's brackets. Oracle: the toolchain's rustfmt (1.12), read on
    /// SPA's `spa_handle`, whose `clear` lost its callback's line -- it
    /// drops a comment between a field's colon and its type and keeps one
    /// in the type's brackets: the field laid open in its brackets, the
    /// line directly above its `unsafe`, and the others left as they are.
    #[test]
    fn a_callback_s_field_written_after_its_name_is_laid_open_in_its_brackets() {
        let spa = BINDINGS[4];
        let body = "pub struct spa_handle {\n\
                    \x20   pub clear:\n\
                    \x20       ::core::option::Option<unsafe extern \"C\" fn(handle: *mut spa_handle) -> ::core::ffi::c_int>,\n\
                    }\n";
        let written = annotated(
            &spa,
            &Directories::of(&spa, Path::new("/")),
            &Said {
                body,
                index: &indexed(
                    "spa_handle",
                    "/usr/include/spa-0.2/spa/support/plugin.h:30:8",
                    true,
                ),
                defines: "",
            },
            "",
            "",
            &List::default(),
        )
        .expect("annotated");
        assert!(
            written.ends_with(
                "pub struct spa_handle {\n\
                 \x20   pub clear: ::core::option::Option<\n\
                 \x20       // SAFETY: SP-1: a function SPA calls back, typed as its header declares it.\n\
                 \x20       unsafe extern \"C\" fn(handle: *mut spa_handle) -> ::core::ffi::c_int,\n\
                 \x20   >,\n\
                 }\n"
            ),
            "{written}"
        );
        let callback = "unsafe extern \"C\" fn(handle: *mut spa_handle) -> ::core::ffi::c_int";
        for (previous, line) in [
            (
                "    pub version: u32,",
                format!("    pub clear: ::core::option::Option<{callback}>,"),
            ),
            (
                "    pub clear: ::core::option::Option<",
                format!("        {callback},"),
            ),
            ("    pub clear:", format!("        *mut {callback},")),
        ] {
            assert_eq!(callback_opened(Some(previous), &line), None, "{line}");
        }
    }

    /// Verifies: REQ-CI-640. Technique: a worked example of a plugin
    /// interface's binding, and error guessing, a block of foreign
    /// declarations where none may be. Oracle: the module's specification,
    /// steps 2 and 6, written out by hand -- each item said from the
    /// interface's own directory, a callback's line above its type, the
    /// `SAFETY:` comment once before the declarations, and no block and no
    /// link attribute; and its header's step 6 and source said as the
    /// source is.
    #[test]
    fn a_plugin_interface_s_binding_declares_no_function_and_links_nothing() {
        let spa = BINDINGS[4];
        let directories = Directories::of(&spa, Path::new("/"));
        assert_eq!(
            directories.include("/usr/include/spa-0.2/spa/support/plugin.h"),
            Ok("<spa/support/plugin.h>".to_owned())
        );
        assert_eq!(
            directories.owner("SPA", "/usr/include/spa-0.2/spa/support/plugin.h"),
            "SPA's"
        );
        assert_eq!(
            directories.include("/usr/include/stdint.h"),
            Ok("<stdint.h>".to_owned())
        );
        let index = indexed(
            "spa_handle",
            "/usr/include/spa-0.2/spa/support/plugin.h:30:8",
            true,
        );
        let body = "pub struct spa_handle {\n\
                    \x20   pub clear: ::std::option::Option<\n\
                    \x20       unsafe extern \"C\" fn(handle: *mut spa_handle) -> ::std::os::raw::c_int,\n\
                    \x20   >,\n\
                    }\n";
        let safety = "// SAFETY: SP-1: SPA's own.\n";
        let written = annotated(
            &spa,
            &directories,
            &Said {
                body,
                index: &index,
                defines: "",
            },
            "HEADER\n",
            safety,
            &List::default(),
        );
        let expected = "HEADER\n\
             // SAFETY: SP-1: SPA's own.\n\
             /// SPA's `spa_handle`, defined in `<spa/support/plugin.h>`.\n\
             pub struct spa_handle {\n\
             \x20   pub clear: ::std::option::Option<\n\
             \x20       // SAFETY: SP-1: a function SPA calls back, typed as its header declares it.\n\
             \x20       unsafe extern \"C\" fn(handle: *mut spa_handle) -> ::std::os::raw::c_int,\n\
             \x20   >,\n\
             }\n";
        assert_eq!(written.as_deref(), Ok(expected));
        let declaring = format!("{body}unsafe extern \"C\" {{\n}}\n");
        assert_eq!(
            annotated(
                &spa,
                &directories,
                &Said {
                    body: &declaring,
                    index: &index,
                    defines: "",
                },
                "",
                safety,
                &List::default(),
            ),
            Err(Unannotated::Linked { count: 1 })
        );
        let said = header(
            &spa,
            &Headers {
                version: "1.4.2-1".to_owned(),
                pin: None,
                root: PathBuf::from("/"),
            },
            &Made {
                libclang: "19.1.7".to_owned(),
                rustfmt: "1.8.0-stable (ded5c06cf2 2025-08-04)".to_owned(),
            },
            &List::default(),
            "MIT",
        );
        for part in [
            "// Generated by bindgen 0.73.2 from PipeWire 1.4's headers,\n\
             // under the MIT licence,\n",
            "// from the headers this package installs:\n\
             // libspa-0.2-dev 1.4.2-1, /usr/include/spa-0.2\n",
            "//     -- \\\n//     -I/usr/include/spa-0.2\n",
            "// 6. no block of foreign declarations -- nothing is linked: the plugins\n",
            "//    `// SAFETY: SP-1: a function SPA calls back, typed as its header",
        ] {
            assert!(said.contains(part), "{part}\n---\n{said}");
        }
        assert!(!said.contains("the link attributes"), "{said}");
        for line in said.lines() {
            assert!(line.len() <= 100, "a line of at most 100 bytes: {line}");
            assert_eq!(line, line.trim_end(), "no trailing blank: {line:?}");
        }
    }

    /// Verifies: REQ-CI-640. Technique: error guessing, one construct a
    /// case that no change places. Oracle: the module's rule that nothing
    /// is written the changes do not account for.
    #[test]
    fn what_no_change_places_stops_the_generation_naming_it() {
        let index = indexed("pam_end", "/usr/include/security/pam_appl.h:33:12", false);
        let directories = system(&PAM);
        let refused = |body: &str| {
            annotated(
                &PAM,
                &directories,
                &Said {
                    body,
                    index: &index,
                    defines: "",
                },
                "",
                "",
                &List::default(),
            )
        };
        let allow = "#[allow(clippy::unnecessary_operation, clippy::identity_op)]";
        for (body, expected) in [
            (
                "#[allow(dead_code)]\nunsafe extern \"C\" {\n}\n".to_owned(),
                Unannotated::Allowed {
                    line: "#[allow(dead_code)]".to_owned(),
                },
            ),
            (
                format!("{allow}\npub fn other();\n"),
                Unannotated::Allowed {
                    line: "pub fn other();".to_owned(),
                },
            ),
            (
                format!("{allow}\nconst _: () = {{\n"),
                Unannotated::Allowed {
                    line: "const _: () = {".to_owned(),
                },
            ),
            (
                allow.to_owned(),
                Unannotated::Allowed {
                    line: String::new(),
                },
            ),
            (
                "unsafe extern \"C\" {\n}\nunsafe extern \"C\" {\n}\n".to_owned(),
                Unannotated::Blocks { count: 2 },
            ),
            (
                "pub fn pam_end();\n".to_owned(),
                Unannotated::Blocks { count: 0 },
            ),
            (
                "unsafe extern \"C\" {\n}\n#[repr(C)]".to_owned(),
                Unannotated::Unattached {
                    attributes: vec!["#[repr(C)]".to_owned()],
                },
            ),
            (
                "#[derive(Hash, Frob)]\npub fn pam_end();\n".to_owned(),
                Unannotated::Underived {
                    traits: vec!["Frob".to_owned()],
                },
            ),
            (
                "pub fn pam_end(e: c_int);\n".to_owned(),
                Unannotated::Unnamed {
                    parameter: "e".to_owned(),
                    kind: "c_int".to_owned(),
                },
            ),
            (
                "pub fn pam_start();\n".to_owned(),
                Unannotated::Unplaced {
                    kind: "fn".to_owned(),
                    name: "pam_start".to_owned(),
                },
            ),
        ] {
            assert_eq!(refused(&body), Err(expected.clone()), "{body}");
            assert_ne!(expected.to_string(), "", "each finding said");
        }
    }

    /// Verifies: REQ-CI-640. Technique: equivalence partitioning, a
    /// binding with renames and opaque types and one without. Oracle: the
    /// header's own description of the generator, and the job's reading of
    /// its package line.
    #[test]
    fn the_header_says_what_generated_the_file_from_what_and_how() {
        let made = Made {
            libclang: "19.1.7".to_owned(),
            rustfmt: "1.8.0-stable (ded5c06cf2 2025-08-04)".to_owned(),
        };
        let package = |version: &str| Headers {
            version: version.to_owned(),
            pin: None,
            root: PathBuf::from("/"),
        };
        let pam = header(
            &PAM,
            &package("1.7.0-5"),
            &made,
            &List::default(),
            "Apache-2.0",
        );
        let lines: Vec<&str> = pam.lines().collect();
        assert_eq!(lines[0], "// SPDX-License-Identifier: Apache-2.0");
        assert!(
            lines.contains(&"// libpam0g-dev 1.7.0-5, /usr/include/security"),
            "{pam}"
        );
        assert!(
            lines.contains(
                &"// `cargo xtask build binding atomos-pam` (atomos-ci's binding), which does"
            ),
            "{pam}"
        );
        assert!(
            lines.contains(
                &"// with libclang 19.1.7 and rustfmt 1.8.0-stable (ded5c06cf2 2025-08-04),"
            ),
            "the tools as they name themselves: {pam}"
        );
        assert!(pam.contains("//    none in this binding;"), "{pam}");
        assert!(
            pam.contains("//    `// SAFETY: PAM-6: a function Linux-PAM calls back"),
            "{pam}"
        );
        assert!(!pam.contains("--opaque-type"), "{pam}");
        assert!(
            pam.ends_with(
                "\n//! atomos's own.\n//!\n//! Linux-PAM's C interface as the safe layer calls it: the declarations of\n\
                 //! exactly the symbols of `bindings.list`, generated (see the header).\n\n"
            ),
            "{pam}"
        );
        let openssl = header(
            &OPENSSL,
            &package("3.5.10-1~deb13u1"),
            &made,
            &List::default(),
            "Apache-2.0",
        );
        for line in [
            "//     --opaque-type conf_method_st \\",
            "//     --opaque-type v3_ext_ctx \\",
            "//    `engine` for `ENGINE`;",
            "//     --default-macro-constant-type signed \\",
            "//     --disable-header-comment",
        ] {
            assert!(
                openssl.lines().any(|written| written == line),
                "{line}: {openssl}"
            );
        }
        assert!(!openssl.contains("--no-prepend-enum-name"), "{openssl}");
        for written in [&pam, &openssl] {
            for line in written.lines() {
                assert!(line.len() <= 100, "a line of at most 100 bytes: {line}");
                assert_eq!(line, line.trim_end(), "no trailing blank: {line:?}");
            }
        }
    }

    /// Verifies: REQ-CI-640. Technique: a worked example, a binding of the
    /// sysroot's in a crate offered under MIT as well. Oracle: the header's
    /// own description of the generator, and C-LICENCE-2 -- the crate's
    /// licence first.
    #[test]
    fn a_sysroot_binding_s_header_names_its_component_its_pin_and_its_crate_s_licence() {
        let made = Made {
            libclang: "19.1.7".to_owned(),
            rustfmt: "1.8.0-stable (ded5c06cf2 2025-08-04)".to_owned(),
        };
        // Its component, release and pin, the arguments clang is handed
        // with the sysroot named by its variable, and no link attribute.
        let pin = "d".repeat(64);
        let laid = header(
            &LAID,
            &Headers {
                version: "2.4.5".to_owned(),
                pin: Some(pin.clone()),
                root: PathBuf::from(SYSROOT),
            },
            &made,
            &List::default(),
            "MIT OR Apache-2.0",
        );
        assert!(
            laid.starts_with("// SPDX-License-Identifier: MIT OR Apache-2.0\n"),
            "the crate's licence, a shared part's (C-LICENCE-2): {laid}"
        );
        let tail = [
            "//     --sort-semantically \\",
            "//     --no-prepend-enum-name \\",
            "//     --disable-header-comment \\",
            "//     -- \\",
            "//     -I$ATOMOS_SYSROOT/usr/include/libz \\",
            "//     -I$ATOMOS_SYSROOT/usr/include/libspl \\",
            "//     -D_GNU_SOURCE",
            "//",
        ]
        .join("\n");
        for part in [
            "// Generated by bindgen 0.73.2 from Z 2.4.5's headers,\n// under the Z licence,\n",
            "// from the headers this component of the project's sysroot lays, held\n\
             // to its pin by atomos-sysroot, and its pin's SHA-256:\n\
             // z 2.4.5, usr/include/libz usr/include/libspl\n",
            &format!("// {pin}\n//\n"),
            &tail,
            "//    each of the two with the arguments after bindgen's `--`;\n",
            "// 6. directly above its one `unsafe extern \"C\"` block, the `SAFETY:`\n\
             //    comment of `generate/safety.txt` and no link attribute",
            "//    `// SAFETY: Z-1: a function Z calls back, typed as its header",
        ] {
            assert!(laid.contains(part), "{part}\n---\n{laid}");
        }
        assert!(!laid.contains(SYSROOT), "no path of the machine: {laid}");
        assert!(!laid.contains("--default-macro-constant-type"), "{laid}");
        assert!(!laid.contains("the link attributes"), "{laid}");
        for line in laid.lines() {
            assert!(line.len() <= 100, "a line of at most 100 bytes: {line}");
            assert_eq!(line, line.trim_end(), "no trailing blank: {line:?}");
        }
    }

    /// bindgen 0.73.2's output, over `<stdio.h>`, for `vsnprintf` alone
    /// with the fixed options (`--use-core`), as bindgen wrote it on
    /// 2026-12-29: the structure it writes for a `va_list`, its layout
    /// assertion, and the parameter a pointer to it.
    const VARIADIC: &str = "#[repr(C)]\n\
                            #[derive(Debug, Copy, Clone)]\n\
                            pub struct __va_list_tag {\n\
                            \x20   pub gp_offset: ::core::ffi::c_uint,\n\
                            \x20   pub fp_offset: ::core::ffi::c_uint,\n\
                            \x20   pub overflow_arg_area: *mut ::core::ffi::c_void,\n\
                            \x20   pub reg_save_area: *mut ::core::ffi::c_void,\n\
                            }\n\
                            #[allow(clippy::unnecessary_operation, clippy::identity_op)]\n\
                            const _: () = {\n\
                            \x20   [\"Size of __va_list_tag\"][::core::mem::size_of::<__va_list_tag>() - 24usize];\n\
                            \x20   [\"Offset of field: __va_list_tag::gp_offset\"]\n\
                            \x20       [::core::mem::offset_of!(__va_list_tag, gp_offset) - 0usize];\n\
                            };\n\
                            unsafe extern \"C\" {\n\
                            \x20   pub fn vsnprintf(\n\
                            \x20       __s: *mut ::core::ffi::c_char,\n\
                            \x20       __maxlen: ::core::ffi::c_ulong,\n\
                            \x20       __format: *const ::core::ffi::c_char,\n\
                            \x20       __arg: *mut __va_list_tag,\n\
                            \x20   ) -> ::core::ffi::c_int;\n\
                            }\n";

    /// Verifies: REQ-CI-640. Technique: a worked example (bindgen's own
    /// output for `vsnprintf`) and error guessing. Oracle: decision 0422
    /// §3.3 and the pinned toolchain's `core::ffi::VaList`, stable since
    /// Rust 1.99.0 -- the parameter is Rust's `VaList`, the structure and
    /// its assertion go, and an `__va_list_tag` no step places stops the
    /// generation, naming its line.
    #[test]
    fn a_va_list_is_rust_s_and_the_structure_bindgen_writes_for_it_goes() {
        let written = va_listed(VARIADIC).expect("placed");
        assert_eq!(
            written,
            "unsafe extern \"C\" {\n\
             \x20   pub fn vsnprintf(\n\
             \x20       __s: *mut ::core::ffi::c_char,\n\
             \x20       __maxlen: ::core::ffi::c_ulong,\n\
             \x20       __format: *const ::core::ffi::c_char,\n\
             \x20       __arg: ::core::ffi::VaList<'_>,\n\
             \x20   ) -> ::core::ffi::c_int;\n\
             }\n"
        );
        let callback = "pub type log = ::core::option::Option<\n\
                        \x20   unsafe extern \"C\" fn(format: *const ::core::ffi::c_char, args: *mut __va_list_tag),\n\
                        >;\n";
        assert!(
            va_listed(callback)
                .expect("placed")
                .contains("args: ::core::ffi::VaList<'_>"),
            "a callback's va_list too"
        );
        assert_eq!(
            va_listed(&format!(
                "pub type va_list = __builtin_va_list;\n\
                 pub type __builtin_va_list = [__va_list_tag; 1usize];\n\
                 pub type kept = ::core::ffi::c_int;\n{VARIADIC}"
            )),
            Ok(format!("pub type kept = ::core::ffi::c_int;\n{written}")),
            "the aliases of the compiler's va_list go with it"
        );
        let untouched = "pub fn f();\n";
        assert_eq!(va_listed(untouched).as_deref(), Ok(untouched));
        for (body, line) in [
            (
                "pub type __builtin_va_list = [__va_list_tag; 1usize];\n\
                 pub type va_list = __builtin_va_list;\n\
                 pub static mut list: va_list;\n",
                "pub static mut list: va_list;",
            ),
            (
                "pub struct __va_list_tag {\n    pub gp_offset: u32,\n",
                "pub struct __va_list_tag {",
            ),
        ] {
            assert_eq!(
                va_listed(body),
                Err(Unannotated::VaList {
                    line: line.to_owned()
                }),
                "{body}"
            );
        }
    }

    /// A body of bindgen's for the safe marks: a function of no argument,
    /// one of a pointer, one of a handle integer, one of a callback.
    const MARKED: &str = "#[repr(transparent)]\n\
                          #[derive(Debug, Copy, Clone)]\n\
                          pub struct handle_t(pub ::core::ffi::c_uint);\n\
                          unsafe extern \"C\" {\n\
                          \x20   pub fn g() -> ::core::ffi::c_int;\n\
                          \x20   pub fn h(o: *mut ::core::ffi::c_void) -> ::core::ffi::c_int;\n\
                          \x20   pub fn k(\n\
                          \x20       count: ::core::ffi::c_int,\n\
                          \x20       handle: handle_t,\n\
                          \x20   ) -> ::core::ffi::c_int;\n\
                          \x20   pub fn m(call: ::core::option::Option<unsafe extern \"C\" fn()>);\n\
                          }\n";

    /// The index of [`MARKED`]'s names.
    fn marked_index() -> String {
        ["handle_t", "g", "h", "k", "m"]
            .map(|name| indexed(name, "/usr/include/security/pam_appl.h:1:1", true))
            .join("\n")
    }

    /// [`MARKED`] annotated as `list` marks it.
    fn marked(list: &str) -> Result<String, Unannotated> {
        let list = crate::binding::generator::listed(list).expect("a list");
        annotated(
            &PAM,
            &system(&PAM),
            &Said {
                body: MARKED,
                index: &marked_index(),
                defines: "",
            },
            "",
            "",
            &list,
        )
    }

    /// Verifies: REQ-CI-640. Technique: decision table -- a function of no
    /// argument, of a pointer, of a handle integer the list makes a new
    /// type, of a callback, and a mark on no function. Oracle: decision
    /// 0422 §3.4 -- `safe fn` only for a function that takes and answers
    /// no pointer or handle and takes no variadic argument, its `///` naming the
    /// precondition its line names; any other is refused by name.
    #[test]
    fn a_function_marked_safe_is_declared_safe_where_it_takes_nothing_unsafe() {
        let written = marked("g safe PAM-6\nh\nhandle_t newtype\nk\nm\n").expect("annotated");
        assert!(
            written.contains(
                "    /// Linux-PAM's `g`, declared in `<security/pam_appl.h>`.\n    ///\n    /// \
                 Declared safe (PAM-6, its line in `bindings.list`): it takes and\n    /// \
                 answers no pointer, callback or handle, takes no variadic argument\n    /// \
                 and touches no state.\n    pub safe fn g() \
                 -> ::core::ffi::c_int;"
            ),
            "{written}"
        );
        assert!(written.contains("    pub fn h("), "unmarked: {written}");
        assert_eq!(
            crate::binding::generator::declared(&written)
                .into_iter()
                .collect::<Vec<_>>(),
            ["g", "h", "handle_t", "k", "m"],
            "a safe function is declared all the same"
        );
        for (list, symbol, taken) in [
            (
                "g\nh safe PAM-6\nhandle_t newtype\nk\nm\n",
                "h",
                "a pointer",
            ),
            (
                "g\nh\nhandle_t newtype\nk safe PAM-6\nm\n",
                "k",
                "the handle handle_t",
            ),
            (
                "g\nh\nhandle_t newtype\nk\nm safe PAM-6\n",
                "m",
                "a callback",
            ),
        ] {
            assert_eq!(
                marked(list),
                Err(Unannotated::Unsafe {
                    symbol: symbol.to_owned(),
                    taken: taken.to_owned()
                }),
                "{list}"
            );
        }
        assert_eq!(
            marked("g\nh\nhandle_t safe PAM-6\nk\nm\n"),
            Err(Unannotated::Unfunctioned {
                symbol: "handle_t".to_owned()
            })
        );
        let lines = [
            "    pub fn v(format: *const c_char, ...);",
            "    pub fn w(arguments: ::core::ffi::VaList<'_>);",
        ];
        assert_eq!(
            super::taken(&lines[..1], &std::collections::BTreeSet::new()).as_deref(),
            Some("a pointer")
        );
        assert_eq!(
            super::taken(
                &["    pub fn v(count: c_int, ...);"],
                &std::collections::BTreeSet::new()
            )
            .as_deref(),
            Some("a variadic argument")
        );
        assert_eq!(
            super::taken(&lines[1..], &std::collections::BTreeSet::new()).as_deref(),
            Some("a va_list")
        );
    }

    /// Verifies: REQ-CI-640. Technique: error guessing. Oracle: decision
    /// 0422 §3.3 -- a C enumeration is constants of its type, so a Rust
    /// `enum` in bindgen's output stops the generation, naming it.
    #[test]
    fn a_rust_enumeration_stops_the_generation_naming_it() {
        let directories = system(&PAM);
        let said = Said {
            body: "#[repr(u32)]\n#[derive(Debug, Clone, Copy)]\npub enum colour {\n    RED = 0,\n}\n",
            index: "",
            defines: "",
        };
        assert_eq!(
            annotated(&PAM, &directories, &said, "", "", &List::default()),
            Err(Unannotated::Enumeration {
                name: "colour".to_owned()
            })
        );
        assert!(
            Unannotated::Enumeration {
                name: "colour".to_owned()
            }
            .to_string()
            .contains("a C enumeration is constants of its type")
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-640. Technique: property. Oracle: invariants
        /// of the changes -- a line the renames have named is named again
        /// to itself, so that generating twice changes nothing; the
        /// readings of any text end without a panic.
        #[test]
        fn renaming_is_idempotent_and_any_text_is_read_without_a_panic(
            line in "[a-zA-Z_:*, ()e]{0,60}",
            text in "\\PC{0,200}",
        ) {
            if let Ok(once) = renamed(&OPENSSL, &line) {
                proptest::prop_assert_eq!(renamed(&OPENSSL, &once), Ok(once.clone()));
            }
            let _ = declared(&text);
            let _ = defined(&text);
            let _ = item(&text);
            let said = Said {
                body: &text,
                index: &text,
                defines: &text,
            };
            let _ = annotated(&PAM, &system(&PAM), &said, "", "", &List::default());
            let laid = Directories::of(&LAID, Path::new(SYSROOT));
            let _ = annotated(&LAID, &laid, &said, "", "", &List::default());
        }

        /// Verifies: REQ-CI-640. Technique: property. Oracle: §5d rule 24
        /// -- a derive keeps its traits and lists them in std's order.
        #[test]
        fn a_derive_keeps_its_traits_in_std_s_order(
            traits in proptest::sample::subsequence(super::STD.to_vec(), 1..=9).prop_shuffle(),
        ) {
            let line = format!("#[derive({})]", traits.join(", "));
            let ordered = derived(&line).expect("std's traits alone");
            let inner = ordered
                .strip_prefix("#[derive(")
                .and_then(|rest| rest.strip_suffix(")]"))
                .expect("a derive");
            let written: Vec<&str> = inner.split(", ").collect();
            let mut sorted = traits.clone();
            sorted.sort_by_key(|name| super::STD.iter().position(|known| known == name));
            proptest::prop_assert_eq!(written, sorted);
        }
    }
}
