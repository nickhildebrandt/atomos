// SPDX-License-Identifier: Apache-2.0

//! The base held to the line kernel's own definitions (roadmap M4.327;
//! selinuxhardening §1 rule 5): its classes and their permissions, its
//! initial security identifiers in their order, and the policy
//! capabilities it knows, each read from the header Linux 7.3.11 defines
//! them in, kept as its fixture (`tests/fixtures/linux-7.3.11/`, taken from
//! the release the line's recipe pins, ATTRIBUTION.md).
//!
//! **This equality is what makes `(handleunknown reject)` safe.** The
//! kernel refuses to load a policy that lacks a class or a permission the
//! kernel defines (`security/selinux/ss/services.c`, `security_load_policy`
//! under `reject_unknown`), rather than allowing what the policy does not
//! name (`allow`) or refusing it without a word (`deny`). With the base's
//! classes and permissions equal to the kernel's, such a refusal can only
//! happen at a build whose kernel and base disagree -- where this test
//! fails first -- and never at a person's boot. A kernel of another
//! release moves the fixture and this test with it: [`the_line_kernel`]
//! holds the fixture's release to the recipe's.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_selinux_compiler::base::{self, capabilities, classes, identifiers, object_managers};
use atomos_selinux_policy::Statement;

/// The release the fixtures come from.
const RELEASE: &str = "7.3.11";

/// A fixture of the line kernel's release, by its file name.
fn header(file: &str) -> String {
    let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(format!("linux-{RELEASE}"))
        .join(file);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|why| panic!("{}: {}", path.display(), atomos_error::said(&why)))
}

/// What a C header says once its comments are gone: each `/* ... */` and
/// each `// ...` up to its line's end, replaced by a blank.
fn uncommented(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("/*") {
            let end = after.find("*/").expect("a comment closed");
            out.push(' ');
            rest = &after[end + 2..];
        } else if let Some(after) = rest.strip_prefix("//") {
            rest = after.find('\n').map_or("", |end| &after[end..]);
        } else {
            let character = rest.chars().next().expect("a character");
            out.push(character);
            rest = &rest[character.len_utf8()..];
        }
    }
    out
}

/// A word of a C initialiser as the headers write them: a string, a name,
/// or one of the marks `{`, `}` and `,`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Word {
    /// A string literal's text.
    Text(String),
    /// A name: a macro, or `NULL`.
    Named(String),
    /// A mark.
    Mark(char),
}

/// The words of `text`, a header's part without comments or directives.
fn header_words(text: &str) -> Vec<Word> {
    let mut words = Vec::new();
    let mut rest = text;
    while let Some(character) = rest.chars().next() {
        if character.is_whitespace() || character == '\\' {
            rest = &rest[1..];
        } else if character == '"' {
            let end = rest[1..].find('"').expect("a string closed");
            words.push(Word::Text(rest[1..=end].to_owned()));
            rest = &rest[end + 2..];
        } else if "{},".contains(character) {
            words.push(Word::Mark(character));
            rest = &rest[1..];
        } else if character.is_ascii_alphabetic() || character == '_' {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            words.push(Word::Named(rest[..end].to_owned()));
            rest = &rest[end..];
        } else {
            panic!("a word no initialiser of the headers holds: {rest:.40}");
        }
    }
    words
}

/// Each `#define` of `text` whose name begins with `COMMON_`: its name and
/// its words, its continued lines joined.
fn macros(text: &str) -> BTreeMap<String, Vec<Word>> {
    let joined = text.replace("\\\n", " ");
    joined
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("#define "))
        .filter(|definition| definition.starts_with("COMMON_"))
        .map(|definition| {
            let (name, body) = definition
                .split_once(char::is_whitespace)
                .expect("a macro with a body");
            (name.to_owned(), header_words(body))
        })
        .collect()
}

/// The strings `words` names, each macro of `macros` expanded where it
/// stands, up to the `NULL` that ends a list.
fn macros_expanded(words: &[Word], macros: &BTreeMap<String, Vec<Word>>) -> Vec<String> {
    let mut names = Vec::new();
    for word in words {
        match word {
            Word::Text(text) => names.push(text.clone()),
            Word::Named(name) if name == "NULL" => break,
            Word::Named(name) => names.extend(macros_expanded(
                macros
                    .get(name)
                    .unwrap_or_else(|| panic!("the macro {name}")),
                macros,
            )),
            Word::Mark(_) => {}
        }
    }
    names
}

/// The text of `text` from the first line holding `opening` to the first
/// `};` after it, without its preprocessor lines.
fn initialiser<'a>(text: &'a str, opening: &str) -> Vec<&'a str> {
    let start = text
        .find(opening)
        .unwrap_or_else(|| panic!("{opening} in the header"));
    let body = &text[start + opening.len()..];
    let end = body.find("};").expect("the initialiser closed");
    body[..end]
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect()
}

/// The kernel's classes in its order, each with its permissions in their
/// order, macros expanded: `secclass_map` of `classmap.h`.
fn kernel_classes() -> Vec<(String, Vec<String>)> {
    let text = uncommented(&header("classmap.h"));
    let macros = macros(&text);
    let body = initialiser(&text, "secclass_map[] = {").join("\n");
    // Each class is `{ "name", { permissions..., NULL } }`: split at the
    // braces' depth.
    let mut classes = Vec::new();
    let mut depth = 0;
    let mut entry: Vec<Word> = Vec::new();
    for word in header_words(&body) {
        match word {
            Word::Mark('{') => depth += 1,
            Word::Mark('}') => {
                depth -= 1;
                if depth == 0 && !entry.is_empty() {
                    let mut names = macros_expanded(&entry, &macros).into_iter();
                    let class = names.next().expect("a class's name");
                    classes.push((class, names.collect()));
                    entry.clear();
                }
            }
            // The `{ NULL, {} }` that ends the table names no class.
            Word::Named(ref null) if depth == 1 && null == "NULL" && entry.is_empty() => {}
            Word::Text(_) | Word::Named(_) => entry.push(word),
            Word::Mark(_) => {}
        }
    }
    classes
}

/// The base's classes in their order, each with the permissions of its
/// common first and its own after, in their order: as the kernel numbers
/// them.
fn base_classes() -> Vec<(String, Vec<String>)> {
    let policy = base::policy().expect("the base");
    let mut commons = BTreeMap::new();
    let mut own = BTreeMap::new();
    let mut of_common = BTreeMap::new();
    let mut order = Vec::new();
    for statement in policy.statements() {
        match statement {
            Statement::Common { name, permissions } => {
                commons.insert(name.clone(), permissions.names().to_vec());
            }
            Statement::Class { name, permissions } => {
                own.insert(
                    name.clone(),
                    permissions
                        .as_ref()
                        .map_or_else(Vec::new, |permissions| permissions.names().to_vec()),
                );
            }
            Statement::ClassCommon { class, common } => {
                of_common.insert(class.clone(), common.clone());
            }
            Statement::ClassOrder(classes) => order = classes.names().to_vec(),
            _ => {}
        }
    }
    order
        .iter()
        .map(|class| {
            let mut permissions: Vec<String> =
                of_common.get(class).map_or_else(Vec::new, |common| {
                    commons[common].iter().map(ToString::to_string).collect()
                });
            permissions.extend(own[class].iter().map(ToString::to_string));
            (class.to_string(), permissions)
        })
        .collect()
}

/// Requirement: the base's classes and permissions are the line kernel's,
/// class by class in the kernel's order and permission by permission in
/// the order the kernel numbers them -- so that the kernel never refuses
/// the policy for a class or permission it lacks (`handleunknown reject`;
/// selinuxhardening §1 rule 5) but at a build whose kernel and base
/// disagree, which is here. Verifies: M4.327. Technique: equality over the
/// whole table. Oracle: reference -- `secclass_map` of Linux 7.3.11's
/// `security/selinux/include/classmap.h`, its macros expanded.
///
/// What object managers in user space ask beside (`object_managers`) is
/// taken off first: each permission after the kernel's own in its class,
/// each class of user space alone after the kernel's.
#[test]
fn the_base_s_classes_and_permissions_are_the_line_kernel_s() {
    let kernel = kernel_classes();
    assert!(kernel.len() > 90, "{kernel:?}");
    let mut base = base_classes();
    let of_user_space = base.split_off(kernel.len());
    for (class, permissions) in &mut base {
        if let Some(asked) = object_managers::ASKED
            .iter()
            .find(|asked| asked.class == class.as_str())
        {
            let own = permissions.len() - asked.permissions.len();
            assert_eq!(permissions.split_off(own), asked.permissions, "{class}");
        }
    }
    assert_eq!(base, kernel);
    assert_eq!(classes::CLASSES.len(), kernel.len());
    let asked: Vec<(String, Vec<String>)> = object_managers::ASKED
        .iter()
        .filter(|asked| kernel.iter().all(|(class, _)| class != asked.class))
        .map(|asked| {
            (
                asked.class.to_owned(),
                asked.permissions.iter().map(ToString::to_string).collect(),
            )
        })
        .collect();
    assert_ne!(asked.len(), 0);
    assert_eq!(of_user_space, asked);
}

/// Requirement: the base's initial security identifiers are the line
/// kernel's, in its order, each the kernel names by its name and with a
/// context, and each slot it leaves unnamed held by the name it once had,
/// with no context -- so that the base never prints a `sid` the kernel
/// uses without its `sidcontext`.
/// Verifies: M4.327. Technique: equality over the whole order. Oracle:
/// reference -- `initial_sid_to_string` of Linux 7.3.11's
/// `security/selinux/include/initial_sid_to_string.h`.
#[test]
fn the_base_s_initial_identifiers_are_the_line_kernel_s_in_its_order() {
    let text = uncommented(&header("initial_sid_to_string.h"));
    let body = initialiser(&text, "initial_sid_to_string[] = {").join("\n");
    let kernel: Vec<Option<String>> = header_words(&body)
        .into_iter()
        .filter_map(|word| match word {
            Word::Text(name) => Some(Some(name)),
            Word::Named(null) if null == "NULL" => Some(None),
            _ => None,
        })
        .collect();
    // The first is the value zero, which no identifier has.
    let (zero, kernel) = kernel.split_first().expect("the zero placeholder");
    assert_eq!(zero, &None);
    // Each identifier by its name and whether it has a context: the
    // kernel's named slots each with one, its unnamed ones with none.
    let base: Vec<(&str, bool)> = identifiers::IDENTIFIERS
        .iter()
        .map(|identifier| (identifier.name, identifier.context.is_some()))
        .collect();
    let named: Vec<(&str, bool)> = kernel
        .iter()
        .zip(&base)
        .map(|(kernel, (name, _))| match kernel {
            Some(kernel) => (kernel.as_str(), true),
            None => (*name, false),
        })
        .collect();
    assert_eq!(base, named);
    assert_eq!(base.len(), kernel.len());
    // The names of the unnamed slots, which the header keeps in comments.
    let raw = header("initial_sid_to_string.h");
    let unnamed: Vec<&str> = raw
        .lines()
        .filter_map(|line| line.trim().strip_prefix("NULL, /* ")?.strip_suffix(" */"))
        .filter(|name| !name.contains(' '))
        .collect();
    let unused: Vec<&str> = base
        .iter()
        .filter(|(_, context)| !*context)
        .map(|(name, _)| *name)
        .collect();
    assert_eq!(unused, unnamed);
}

/// Requirement: the policy capabilities the base turns on and those it
/// leaves off, each with its reason, are together the line kernel's, no
/// more and no fewer: none is said unknown at the load and left without
/// effect, and none the kernel knows is left off without a reason said.
/// Verifies: M4.327. Technique: equality of sets. Oracle: reference --
/// `selinux_policycap_names` of Linux 7.3.11's
/// `security/selinux/include/policycap_names.h`.
#[test]
fn the_capabilities_the_base_turns_on_or_leaves_off_are_the_line_kernel_s() {
    let text = uncommented(&header("policycap_names.h"));
    let body = initialiser(&text, "selinux_policycap_names[__POLICYDB_CAP_MAX] = {").join("\n");
    let mut known: Vec<String> = header_words(&body)
        .into_iter()
        .filter_map(|word| match word {
            Word::Text(name) => Some(name),
            _ => None,
        })
        .collect();
    known.sort_unstable();
    let mut said: Vec<String> = capabilities::TURNED_ON
        .iter()
        .chain(&capabilities::LEFT_OFF)
        .map(|(capability, _)| capability.word().to_owned())
        .collect();
    said.sort_unstable();
    assert_eq!(
        said, known,
        "the capabilities of Linux {RELEASE}, each turned on or left off with its reason"
    );
}

/// Requirement: the fixtures are of the release the line's kernel is
/// built from, so that a move of the kernel fails here until they move
/// with it. Verifies: M4.327, M24.103. Technique: equality. Oracle: the
/// line's recipe `linux` (`atomos-base-line`).
#[test]
fn the_fixtures_are_of_the_kernel_release_the_line_builds() {
    let recipes = atomos_base_line::recipes().expect("the line's recipes");
    let linux = recipes
        .iter()
        .find(|recipe| recipe.name.as_str() == "linux")
        .expect("the kernel's recipe");
    assert_eq!(linux.version.as_str(), RELEASE);
}
