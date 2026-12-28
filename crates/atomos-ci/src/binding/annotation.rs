// SPDX-License-Identifier: Apache-2.0

//! bindgen's output made a binding's `src/raw/ffi.rs` (decision 0261): the
//! changes the file holds beyond bindgen's translation of the headers, each
//! a pure function of bindgen's output, clang's index of the headers,
//! their macro definitions and the binding's own words ([`Binding`]):
//!
//! 1. the file's header ([`header`]) above its first line;
//! 2. before every item a `///` naming the C declaration and the header
//!    that holds it ([`Places::doc`]);
//! 3. bindgen's `allow` on a layout assertion becomes an `expect` of
//!    exactly the lint that fires there, with its reason, or goes;
//! 4. a C parameter named `e` or `err` is named by its type, as the
//!    binding's renames say;
//! 5. each derive's traits in std's documented order, as §5d rule 24 holds
//!    every file to: bindgen derives std's traits alone, and writes `Copy`
//!    before `Clone`;
//! 6. the binding's link attributes and `SAFETY:` comment above the one
//!    `unsafe extern "C"` block, and the callback line above each
//!    `unsafe extern "C" fn` type.
//!
//! rustfmt runs on the result afterwards ([`super::generator`]). A
//! construct no step places stops the generation, naming it: nothing is
//! written that the steps do not account for.

use std::collections::BTreeMap;

use super::Binding;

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

/// The directories the C headers are under, the architecture's first.
const INCLUDES: [&str; 2] = ["/usr/include/x86_64-linux-gnu/", "/usr/include/"];

/// Why bindgen's output could not be made the binding: a construct none of
/// the steps places, named.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unannotated {
    /// A header outside the system's include directories.
    #[error("{path} is outside /usr/include")]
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
    /// Not exactly one block of foreign declarations.
    #[error(
        "bindgen's output holds {count} blocks of foreign declarations, where it is told to merge them into one"
    )]
    Blocks {
        /// How many it holds.
        count: usize,
    },
}

/// Where the headers place each C name: what the index declares, and what
/// the preprocessor defines.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Places {
    /// Each declared name: its header, and whether that is its definition.
    declared: BTreeMap<String, (String, bool)>,
    /// Each macro: its header.
    defined: BTreeMap<String, String>,
    /// Each opaque struct's or union's tag in bindgen's output.
    opaque: Vec<String>,
    /// Each tag a typedef of bindgen's output names, the first typedef's.
    aliases: BTreeMap<String, String>,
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
    /// Where the headers place each name, as `index` and `defines` say,
    /// and what of bindgen's output `lines` is opaque or a typedef's.
    #[must_use]
    pub fn of(index: &str, defines: &str, lines: &[&str]) -> Self {
        let mut aliases = BTreeMap::new();
        let mut opaque = Vec::new();
        for (number, line) in lines.iter().enumerate() {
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
        }
    }

    /// The `///` line's text for the item `name` of `kind`: whose
    /// declaration it is and the header that holds it.
    ///
    /// # Errors
    ///
    /// [`Unannotated`], where no header places it or a header is outside
    /// the system's include directories.
    pub fn doc(&self, binding: &Binding, kind: &str, name: &str) -> Result<String, Unannotated> {
        let owner = |path: &str| -> Result<(String, String), Unannotated> {
            Ok((binding.owner_of(path), include(path)?))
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

/// A header's path as a C file includes it: `<openssl/ssl.h>`.
///
/// # Errors
///
/// [`Unannotated::Outside`] for a path outside the include directories.
pub fn include(path: &str) -> Result<String, Unannotated> {
    INCLUDES
        .iter()
        .find_map(|prefix| path.strip_prefix(prefix))
        .map(|relative| format!("<{relative}>"))
        .ok_or_else(|| Unannotated::Outside {
            path: path.to_owned(),
        })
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

/// The binding's file before rustfmt: `header`, then bindgen's output
/// `body` with every change of this module's made, `places` saying where
/// each C name is and `safety` the link attributes and `SAFETY:` comment
/// of the binding's one block of foreign declarations.
///
/// # Errors
///
/// [`Unannotated`], for a construct none of the steps places.
pub fn annotated(
    binding: &Binding,
    body: &str,
    index: &str,
    defines: &str,
    header: &str,
    safety: &str,
) -> Result<String, Unannotated> {
    let lines: Vec<&str> = body.split('\n').collect();
    let places = Places::of(index, defines, &lines);
    let callback = format!(
        "// SAFETY: {}: a function {} calls back, typed as its header declares it.",
        binding.precondition, binding.library
    );
    let mut out: Vec<String> = Vec::with_capacity(lines.len() * 2);
    let mut pending: Vec<String> = Vec::new();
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
        }
        out.append(&mut pending);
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
    let text = out.join("\n");
    let count = text.matches(EXTERN_BLOCK).count();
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

/// The lines a binding's `src/raw/ffi.rs` starts with: what generated it,
/// with which tools as `made` names them, from what and how, over the
/// headers of `package` `version`, and the module's `//!`.
#[must_use]
pub fn header(binding: &Binding, version: &str, made: &Made) -> String {
    let mut lines = vec![
        "// SPDX-License-Identifier: Apache-2.0".to_owned(),
        "//".to_owned(),
        format!(
            "// Generated by bindgen {} from {}'s headers,",
            super::generator::BINDGEN,
            binding.release
        ),
        format!("// {},", binding.licence),
        format!(
            "// with libclang {} and rustfmt {},",
            made.libclang, made.rustfmt
        ),
        "// from the headers this package installs:".to_owned(),
        format!("// {} {version}, {}", binding.package, binding.headers),
        "//".to_owned(),
        format!(
            "// Do not edit: change bindings.list or bindings.h and run `cargo xtask binding {}`",
            binding.name()
        ),
        "// (atomos-ci's binding), which does all that follows. In this crate's".to_owned(),
        "// directory, it runs".to_owned(),
        "//".to_owned(),
        "//   LIBCLANG_PATH=/usr/lib/llvm-19/lib bindgen bindings.h \\".to_owned(),
    ];
    let options = super::generator::options(
        binding,
        "\"^(<the symbols of bindings.list, joined by |>)$\"",
    );
    let last = options.len().saturating_sub(1);
    lines.extend(options.iter().enumerate().map(|(at, option)| {
        let more = if at == last { "" } else { " \\" };
        format!("//     {}{more}", option.join(" "))
    }));
    lines.push("//".to_owned());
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
            "3. the attribute bindgen writes on a layout assertion, an `allow` of",
            "   clippy's unnecessary_operation and identity_op, becomes an `expect`",
            "   of identity_op alone, with its reason, where the assertion subtracts",
            "   `0usize`, and goes where it does not;",
            "4. a C parameter named `e` or `err` is named by its type:",
        ]
        .map(|line| format!("// {line}").trim_end().to_owned()),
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
    lines.extend(
        [
            "5. each derive's traits in std's documented order (section 5d rule 24);",
            "6. directly above its one `unsafe extern \"C\"` block, the link attributes",
            "   and the `SAFETY:` comment of `generate/safety.txt`, and, directly",
            "   above each callback's `unsafe extern \"C\" fn` type, the line",
        ]
        .map(|line| format!("// {line}")),
    );
    lines.push(format!(
        "//    `// SAFETY: {}: a function {} calls back, typed as its header",
        binding.precondition, binding.library
    ));
    lines.push("//    declares it.`".to_owned());
    lines.push(String::new());
    // The origin CONTRIBUTING section 5d rule 47 asks each file of an
    // adopted crate to state first: declarations generated from a C
    // library's headers are atomos's own.
    lines.push("//! atomos's own.".to_owned());
    lines.push("//!".to_owned());
    lines.push(format!(
        "//! {}'s C interface as the safe layer calls it: the declarations of",
        binding.library
    ));
    lines
        .push("//! exactly the symbols of `bindings.list`, generated (see the header).".to_owned());
    lines.push(String::new());
    lines.push(String::new());
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use proptest::strategy::Strategy as _;

    use super::{
        Made, Places, Unannotated, annotated, declared, defined, derived, header, include, item,
        renamed,
    };
    use crate::binding::{BINDINGS, Binding};

    /// OpenSSL's binding: renames, opaque types.
    const OPENSSL: Binding = BINDINGS[0];

    /// Linux-PAM's binding: neither.
    const PAM: Binding = BINDINGS[1];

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
        let places = Places::of(&index(), DEFINES, &lines);
        let said = |binding: &Binding, kind: &str, name: &str| places.doc(binding, kind, name);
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
        let places = Places::of(&index(), DEFINES, &lines);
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
            include("/usr/include/x86_64-linux-gnu/bits/types.h").as_deref(),
            Ok("<bits/types.h>")
        );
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
                "pub fn f(e: *mut ENGINE, err: ::std::os::raw::c_ulong, n: *const *mut BIGNUM);"
            )
            .as_deref(),
            Ok(
                "pub fn f(engine: *mut ENGINE, code: ::std::os::raw::c_ulong, n: *const *mut BIGNUM);"
            )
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
        let written = annotated(&PAM, BODY, &index, DEFINES, "HEADER\n", "SAFETY\n");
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

    /// Verifies: REQ-CI-640. Technique: error guessing, one construct a
    /// case that no change places. Oracle: the module's rule that nothing
    /// is written the changes do not account for.
    #[test]
    fn what_no_change_places_stops_the_generation_naming_it() {
        let index = indexed("pam_end", "/usr/include/security/pam_appl.h:33:12", false);
        let refused = |body: &str| annotated(&PAM, body, &index, "", "", "");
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
        let pam = header(&PAM, "1.7.0-5", &made);
        let lines: Vec<&str> = pam.lines().collect();
        assert_eq!(lines[0], "// SPDX-License-Identifier: Apache-2.0");
        assert!(
            lines.contains(&"// libpam0g-dev 1.7.0-5, /usr/include/security"),
            "{pam}"
        );
        assert!(
            pam.contains("run `cargo xtask binding atomos-pam`"),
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
        let openssl = header(&OPENSSL, "3.5.10-1~deb13u1", &made);
        for line in [
            "//     --opaque-type conf_method_st \\",
            "//     --opaque-type v3_ext_ctx \\",
            "//    `engine` for `ENGINE`;",
            "//     --disable-header-comment",
        ] {
            assert!(
                openssl.lines().any(|written| written == line),
                "{line}: {openssl}"
            );
        }
        for written in [&pam, &openssl] {
            for line in written.lines() {
                assert!(line.len() <= 100, "a line of at most 100 bytes: {line}");
                assert_eq!(line, line.trim_end(), "no trailing blank: {line:?}");
            }
        }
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
            let _ = annotated(&PAM, &text, &text, &text, "", "");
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
