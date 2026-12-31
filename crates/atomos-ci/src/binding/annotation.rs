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
//!    the callback line above each `unsafe extern "C" fn` type;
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
use super::{Binding, Headers, Part, Source};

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

/// The width rustfmt breaks a longer line at: its default `max_width`.
const WIDTH: usize = 100;

/// A line of one callback's type, opened around it. rustfmt keeps a comment
/// above the line only where the line begins its item: one longer than
/// [`WIDTH`] it breaks after the item's `=` or `:`, and a type alone on its
/// line, after a break bindgen made, it joins or leaves there -- in both the
/// comment above the line would no longer stand directly above the `unsafe`
/// it is for, or rustfmt drops it. So the type is opened as rustfmt lays a
/// longer one out, the comment inside its `Option<`, which closes on a line
/// of its own.
struct Opened<'a> {
    /// The line up to and with `Option<`.
    head: &'a str,
    /// The callback's type, from its `unsafe extern "C" fn`.
    inner: &'a str,
    /// The `>` that closes the `Option`, and what follows it.
    tail: &'a str,
}

/// `line` opened around its callback's type, where it holds one inside an
/// `Option<...>` it ends with, and is longer than [`WIDTH`] or begins with
/// the type.
fn opened(line: &str) -> Option<Opened<'_>> {
    const OPTION: &str = "Option<";
    let start = line.find(CALLBACK)?;
    let head = &line[..start];
    let alone = head.trim_start().starts_with("::");
    if !head.ends_with(OPTION) || !(alone || line.len() > WIDTH) {
        return None;
    }
    let close = line.rfind('>').filter(|close| *close > start)?;
    let tail = &line[close..];
    matches!(tail, ">;" | ">,").then(|| Opened {
        head,
        inner: &line[start..close],
        tail,
    })
}

/// `line`, and above a callback's type in it the line `callback`, its
/// `SAFETY:` comment: directly above the line, or inside the type where
/// rustfmt would break or join the line ([`opened`]).
fn commented(line: String, callback: &str) -> Vec<String> {
    if !line.contains(CALLBACK) {
        return vec![line];
    }
    let indent = &line[..line.len() - line.trim_start().len()];
    match opened(&line) {
        Some(opened) => vec![
            opened.head.to_owned(),
            format!("{indent}    {callback}"),
            format!("{indent}    {},", opened.inner),
            format!("{indent}{}", opened.tail),
        ],
        None => vec![format!("{indent}{callback}"), line],
    }
}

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
    /// directories; for a component of the sysroot, its directories below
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

/// The names `index` -- `c-index-test -index-file`'s output -- declares,
/// each with its header and whether it is defined there: a definition is
/// kept before a mere declaration, and the first of each otherwise.
#[must_use]
pub fn declared(index: &str) -> BTreeMap<String, (String, bool)> {
    let mut declared: BTreeMap<String, (String, bool)> = BTreeMap::new();
    for line in index.lines() {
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

/// The type aliases of `formatted`, a binding's file as rustfmt left it,
/// whose callback type the formatting left without the `SAFETY:` comment
/// [`annotated`] put above it -- or, for a callback elsewhere, its line.
/// rustfmt keeps the comment inside a callback's `Option<` where the type
/// stays on lines of its own, and drops it where it joins a short alias
/// onto fewer lines, the `unsafe` then under the alias's `pub type` line
/// rather than under the comment (tpm2-tss's `TSS2_TCTI_FINALIZE_FCN`,
/// 2027-01-01), and a comment put again after the alias's `=` as well.
/// Rule C-UNSAFE-1 reads the comment among the `//` lines directly above
/// the `unsafe`'s line.
#[must_use]
pub fn unsaid(formatted: &str) -> Vec<String> {
    let lines: Vec<&str> = formatted.split('\n').collect();
    let mut found = Vec::new();
    for (number, line) in lines.iter().enumerate() {
        // A comment that names the type -- the file's header says where
        // the comment stands -- is no callback.
        if !line.contains(CALLBACK) || line.trim_start().starts_with("//") {
            continue;
        }
        let said = lines[..number]
            .iter()
            .rev()
            .take_while(|above| above.trim_start().starts_with("//"))
            .any(|above| above.trim_start().starts_with("// SAFETY:"));
        if said {
            continue;
        }
        let alias = [
            Some(*line),
            number
                .checked_sub(1)
                .and_then(|above| lines.get(above).copied()),
        ]
        .into_iter()
        .flatten()
        .find_map(|candidate| candidate.strip_prefix("pub type "))
        .and_then(|rest| rest.split([' ', '=']).next());
        found.push(alias.unwrap_or(*line).to_owned());
    }
    found
}

/// `annotated`, a binding's file before rustfmt, with each of the type
/// aliases `aliases` kept as it is written there (`#[rustfmt::skip]`):
/// bindgen's form of a callback's alias, the type on lines of its own and
/// the `SAFETY:` comment directly above its `unsafe`, which rustfmt would
/// join and drop the comment of ([`unsaid`]).
#[must_use]
pub fn kept_as_written(annotated: &str, aliases: &[String]) -> String {
    let mut out: Vec<&str> = Vec::new();
    for line in annotated.split('\n') {
        let named = line
            .strip_prefix("pub type ")
            .and_then(|rest| rest.split([' ', '=']).next())
            .is_some_and(|name| aliases.iter().any(|alias| alias == name));
        if named {
            // Above the `//` comments directly above the alias -- the
            // `SAFETY:` one where its type is on the alias's own line --,
            // below its documentation.
            let comments = out
                .iter()
                .rev()
                .take_while(|above| {
                    let above = above.trim_start();
                    above.starts_with("//") && !above.starts_with("///")
                })
                .count();
            out.insert(out.len() - comments, "#[rustfmt::skip]");
        }
        out.push(line);
    }
    out.join("\n")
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
    part: &Part<'_>,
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
                    "{indent}///\n{indent}/// Declared safe ({id}, its line in `{}`): it \
                     takes and\n{indent}/// answers no pointer, callback or handle, takes no \
                     variadic argument\n{indent}/// and touches no state.",
                    part.list()
                ));
                line = line.replacen("pub fn ", "pub safe fn ", 1);
                safe.push(symbol);
            }
        }
        out.append(&mut pending);
        out.extend(commented(line, &callback));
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
    let text = out.join("\n");
    // The binding holds its one block; a subject's file one, or none where
    // its list names no function.
    let count = text.matches(EXTERN_BLOCK).count();
    if !(count == 1 || count == 0 && matches!(part, Part::Subject(_))) {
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
    part: &Part<'_>,
) -> String {
    let release = match binding.source {
        Source::Package { release, .. } => release.to_owned(),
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
    lines.extend(command(binding, &clang, list, part));
    lines.extend(steps(binding, !clang.is_empty(), part));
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
        format!(
            "//! exactly the symbols of `{}`, generated (see the header).",
            part.list()
        ),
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
fn command(binding: &Binding, clang: &[String], list: &List, part: &Part<'_>) -> Vec<String> {
    let mut lines = vec![
        "//".to_owned(),
        format!(
            "// Do not edit: change {} or bindings.h and run",
            part.list()
        ),
        format!(
            "// `cargo xtask build binding {}` (atomos-ci's binding), which does",
            binding.name()
        ),
        "// all that follows. In this crate's directory, it runs".to_owned(),
        "//".to_owned(),
        "//   LIBCLANG_PATH=/usr/lib/llvm-19/lib bindgen bindings.h \\".to_owned(),
    ];
    let shown_as = Patterns::shown(list, part, part.blocks());
    let mut shown: Vec<String> = super::generator::options(binding, &shown_as)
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
fn steps(binding: &Binding, argued: bool, part: &Part<'_>) -> Vec<String> {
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
    let linked: &[&str] = match (binding.source, part) {
        (Source::Package { .. }, Part::Subject(_)) => &[
            "6. directly above its one `unsafe extern \"C\"` block, the `SAFETY:`",
            "   comment of `generate/safety.txt` and no link attribute -- the",
            "   binding's own, `src/raw/ffi.rs`'s, link the library once --, and,",
            "   directly above each callback's `unsafe extern \"C\" fn` type, the line",
        ],
        (Source::Package { .. }, Part::Binding { .. }) => &[
            "6. directly above its one `unsafe extern \"C\"` block, the link attributes",
            "   and the `SAFETY:` comment of `generate/safety.txt`, and, directly",
            "   above each callback's `unsafe extern \"C\" fn` type, the line",
        ],
        (Source::Sysroot { .. }, _) => &[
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
        ]
        .map(|line| format!("// {line}")),
    );
    lines.extend([
        format!(
            "// 8. a function {} marks `safe` is declared `safe fn`, its",
            part.list()
        ),
        "//    `///` naming the precondition its line names.".to_owned(),
    ]);
    if let Part::Subject(_) = part {
        lines.extend(
            [
                "9. before its declarations, `use super::ffi::` of what they name of",
                "   the binding's, `src/raw/ffi.rs`, which bindgen was asked not to",
                "   declare again.",
            ]
            .map(|line| format!("// {line}")),
        );
    }
    lines
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use proptest::strategy::Strategy as _;

    use super::{
        Directories, Made, Places, Said, Unannotated, annotated, declared, defined, derived,
        header, item, kept_as_written, opened, renamed, unsaid, va_listed,
    };
    use crate::binding::generator::List;
    use crate::binding::{BINDINGS, Binding, Enumerators, Headers, Macros, Part, Source};

    /// The binding itself, of a crate with no subjects.
    const WHOLE: Part<'static> = Part::Binding { subjects: &[] };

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
        subjects: &[],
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

    /// Verifies: REQ-CI-640. Technique: equivalence partitioning: a line
    /// of no callback, a callback in a field or a parameter, and one a type
    /// alias wraps on the line after its `=`. Oracle: the header's step 6,
    /// and rustfmt, which drops a comment between an alias's `=` and its
    /// type: the callback line stands inside the alias's `Option` instead,
    /// which closes on a line of its own.
    #[test]
    fn a_callback_s_line_stands_directly_above_its_type_in_an_alias_too() {
        let callback = "// SAFETY: X-1: a function X calls back.";
        let lines = |line: &str| super::commented(line.to_owned(), callback);
        assert_eq!(
            lines("pub type kept = ::core::ffi::c_int;"),
            ["pub type kept = ::core::ffi::c_int;"]
        );
        assert_eq!(
            lines("    pub function: ::core::option::Option<unsafe extern \"C\" fn()>,"),
            [
                "    // SAFETY: X-1: a function X calls back.",
                "    pub function: ::core::option::Option<unsafe extern \"C\" fn()>,"
            ]
        );
        assert_eq!(
            lines(
                "    ::core::option::Option<unsafe extern \"C\" fn(context: *mut ::core::ffi::c_void)>;"
            ),
            [
                "    ::core::option::Option<",
                "        // SAFETY: X-1: a function X calls back.",
                "        unsafe extern \"C\" fn(context: *mut ::core::ffi::c_void),",
                "    >;"
            ]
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
            &WHOLE,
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

    /// Verifies: REQ-CI-640. Technique: boundary, a callback's type on a
    /// line of 100 bytes and on one of 101, and alone on its line after a
    /// break. Oracle: rustfmt's default width and its layout of a type alias
    /// -- the longer line and the lone type are opened as rustfmt lays out a
    /// longer type, the comment directly above its `unsafe`; the shorter
    /// line that begins its item stays one line, under it.
    #[test]
    fn a_callback_s_type_rustfmt_would_break_is_opened_around_its_comment() {
        let line = |name: &str| {
            format!(
                "pub type {name} = ::core::option::Option<unsafe extern \"C\" fn(opaque: voidpf, items: uInt) -> voidpf>;"
            )
        };
        let short = line("free");
        let long = line("frees");
        assert_eq!((short.len(), long.len()), (100, 101));
        assert!(opened(&short).is_none());
        let index = [
            indexed("free", "/usr/include/security/_pam_types.h:81:19", false),
            indexed("frees", "/usr/include/security/_pam_types.h:82:19", false),
            indexed("pam_end", "/usr/include/security/pam_appl.h:33:12", false),
        ]
        .join("\n");
        // The one block of foreign declarations every binding holds.
        let block = "unsafe extern \"C\" {\n    pub fn pam_end(pamh: *mut ::core::ffi::c_void) -> ::core::ffi::c_int;\n}\n";
        let written = |body: &str| {
            annotated(
                &PAM,
                &system(&PAM),
                &Said {
                    body: &format!("{body}{block}"),
                    index: &index,
                    defines: DEFINES,
                },
                "",
                "",
                &List::default(),
                &WHOLE,
            )
        };
        let comment =
            "// SAFETY: PAM-6: a function Linux-PAM calls back, typed as its header declares it.";
        let kept = written(&format!("{short}\n")).expect("annotated");
        assert!(kept.contains(&format!("{comment}\n{short}\n")), "{kept}");
        let laid = written(&format!("{long}\n")).expect("annotated");
        assert!(
            laid.contains(&format!(
                "pub type frees = ::core::option::Option<\n    {comment}\n    \
                 unsafe extern \"C\" fn(opaque: voidpf, items: uInt) -> voidpf,\n>;\n"
            )),
            "{laid}"
        );
        let broken = written(
            "pub type free =\n    ::core::option::Option<unsafe extern \"C\" fn(opaque: voidpf) -> voidpf>;\n",
        )
        .expect("annotated");
        assert!(
            broken.contains(&format!(
                "pub type free =\n    ::core::option::Option<\n        {comment}\n        \
                 unsafe extern \"C\" fn(opaque: voidpf) -> voidpf,\n    >;\n"
            )),
            "{broken}"
        );
        assert!(
            opened("    pub field: ::core::option::Option<unsafe extern \"C\" fn()>,").is_none()
        );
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
            &WHOLE,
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
                &WHOLE,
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
            &WHOLE,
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
            &WHOLE,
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
            &WHOLE,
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

    /// Verifies: REQ-CI-640. Technique: a worked example of each form
    /// rustfmt leaves a callback's type in: a short type alias it joined
    /// onto fewer lines, its comment dropped, and a long one it kept on
    /// lines of their own, its comment kept; the alias found kept as
    /// bindgen wrote it, the comment directly above its `unsafe`. Oracle:
    /// rule C-UNSAFE-1's reading, a `// SAFETY:` comment among the `//`
    /// lines directly above the `unsafe`'s line -- any such comment, as the
    /// rule reads it; which precondition it names is the annotation's
    /// table's to say.
    #[test]
    fn a_callback_alias_rustfmt_would_join_is_kept_as_written() {
        let joined = "//    above each callback's `unsafe extern \"C\" fn` type, the line\n\
                      /// tpm2-tss's `TSS2_TCTI_CANCEL_FCN`.\n\
                      pub type TSS2_TCTI_CANCEL_FCN =\n\
                      \x20   ::core::option::Option<unsafe extern \"C\" fn(context: *mut u8) -> u32>;\n\
                      pub struct S {\n\
                      \x20   pub f: ::core::option::Option<unsafe extern \"C\" fn()>,\n\
                      }\n";
        assert_eq!(
            unsaid(joined),
            [
                "TSS2_TCTI_CANCEL_FCN",
                "    pub f: ::core::option::Option<unsafe extern \"C\" fn()>,"
            ]
        );
        let kept = "pub type TSS2_TCTI_TRANSMIT_FCN = ::core::option::Option<\n\
                    \x20   // SAFETY: PAM-6: a function Linux-PAM calls back, typed as its header declares it.\n\
                    \x20   unsafe extern \"C\" fn(context: *mut u8, size: usize, command: *const u8) -> u32,\n\
                    >;\n";
        assert!(unsaid(kept).is_empty(), "a comment rustfmt kept");
        let written = "/// tpm2-tss's `TSS2_TCTI_CANCEL_FCN`.\n\
                       pub type TSS2_TCTI_CANCEL_FCN = ::core::option::Option<\n\
                       \x20   // SAFETY: PAM-6: a function Linux-PAM calls back, typed as its header declares it.\n\
                       \x20   unsafe extern \"C\" fn(context: *mut u8) -> u32,\n\
                       >;\n\
                       pub type TSS2_TCTI_CANCELLED = u32;\n";
        let skipped = kept_as_written(written, &["TSS2_TCTI_CANCEL_FCN".to_owned()]);
        assert_eq!(
            skipped,
            "/// tpm2-tss's `TSS2_TCTI_CANCEL_FCN`.\n\
             #[rustfmt::skip]\n\
             pub type TSS2_TCTI_CANCEL_FCN = ::core::option::Option<\n\
             \x20   // SAFETY: PAM-6: a function Linux-PAM calls back, typed as its header declares it.\n\
             \x20   unsafe extern \"C\" fn(context: *mut u8) -> u32,\n\
             >;\n\
             pub type TSS2_TCTI_CANCELLED = u32;\n"
        );
        assert!(unsaid(&skipped).is_empty(), "the comment directly above");
        let one_line = "/// `A`.\n\
                        // SAFETY: PAM-6: a function Linux-PAM calls back, typed as its header declares it.\n\
                        pub type A = ::core::option::Option<unsafe extern \"C\" fn()>;\n";
        let skipped = kept_as_written(one_line, &["A".to_owned()]);
        assert_eq!(
            skipped,
            "/// `A`.\n\
             #[rustfmt::skip]\n\
             // SAFETY: PAM-6: a function Linux-PAM calls back, typed as its header declares it.\n\
             pub type A = ::core::option::Option<unsafe extern \"C\" fn()>;\n"
        );
        assert!(unsaid(&skipped).is_empty(), "the alias on one line");
        let bindgen_s = "/// tpm2-tss's `TSS2_TCTI_FINALIZE_FCN`.\n\
                         pub type TSS2_TCTI_FINALIZE_FCN =\n\
                         \x20   // SAFETY: TS-1: a function tpm2-tss calls back, typed as its header declares it.\n\
                         \x20   ::core::option::Option<unsafe extern \"C\" fn(tctiContext: *mut u8)>;\n";
        let skipped = kept_as_written(bindgen_s, &["TSS2_TCTI_FINALIZE_FCN".to_owned()]);
        assert_eq!(
            skipped,
            "/// tpm2-tss's `TSS2_TCTI_FINALIZE_FCN`.\n\
             #[rustfmt::skip]\n\
             pub type TSS2_TCTI_FINALIZE_FCN =\n\
             \x20   // SAFETY: TS-1: a function tpm2-tss calls back, typed as its header declares it.\n\
             \x20   ::core::option::Option<unsafe extern \"C\" fn(tctiContext: *mut u8)>;\n"
        );
        assert!(unsaid(&skipped).is_empty(), "the form the binding holds");
    }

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
            &WHOLE,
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
            annotated(&PAM, &directories, &said, "", "", &List::default(), &WHOLE),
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
            let _ = annotated(&PAM, &system(&PAM), &said, "", "", &List::default(), &WHOLE);
            let laid = Directories::of(&LAID, Path::new(SYSROOT));
            let _ = annotated(&LAID, &laid, &said, "", "", &List::default(), &WHOLE);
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
