// SPDX-License-Identifier: Apache-2.0

//! §5d.48, no secret printed: no derived `Debug` prints a field that holds
//! a secret as plain text or bytes.
//!
//! Decision 0156 makes one secret type, `atomos_secret::SecretBox`, with its
//! aliases `SecretString`, `Bytes` and `Key`, whose `Debug` says the type
//! and `withheld`; decision 0074 says a secret is wiped, never printed. That
//! every secret is held so is construction: `zeroize`, and with it
//! `Zeroizing`, is a dependency of `atomos-secret` alone (`deny.toml`), so
//! no other crate can name another wiping type. What construction cannot
//! give is a secret held in a plain `String` or `Vec<u8>` and printed with
//! the rest of its type; this rule is that security invariant, read.
//!
//! [`PRINTED`]: in the code of every crate, a struct, an enum or a union
//! that derives `Debug` -- by any path, under `cfg_attr` too -- holds no
//! field named as a secret whose type is a plain carrier of text or bytes
//! ([`is_secret`], [`carries`]). A name is split into its words, and a word
//! is a secret's by a lexicon measured over the repository, the workspace's
//! one list of them (`atomos_secret_patterns::names`): `password`,
//! `passphrase`, `secret`, `private`, `token`, `psk` and `authorization`
//! held as text or bytes; `key` and `credential` only as bytes and as a
//! field's own name in the singular, where its documentation does not call
//! it public without a secret's word, since as text they name a setting, an
//! entry or a credential; and never where a word says the name holds none
//! -- `public_key`, `SecretReference`, `key_name`, `handle_token`,
//! `NoSecrets`. A field without a name is named by its struct or its
//! variant: `struct Password(String)`. A type of its own -- `tsig::Key`,
//! `PoolKey`, `SecretString` -- is no plain carrier: its `Debug` is judged
//! where it is written.
//!
//! A file the rule cannot read is a finding (fail closed). What it cannot
//! see, said: a type alias of a plain carrier (`type Text = String`), which
//! is a type of its own to the reading; a `Debug` written by hand that
//! prints a secret; a secret in a field whose name says nothing of it --
//! the private SSH keys of atomos-testd's `Handed::logins`, whose `Debug`
//! is written by hand for it -- or whose type alone is named as one
//! (`struct Password { value: String }`), or a key held as text; and an
//! item a macro writes from its variables. Review holds them.

use atomos_secret_patterns::names::{Naming, SECRET_WORDS, naming};
use syn::parse::Parser as _;
use syn::visit::Visit;

use crate::syntax::{self, is_production, is_test};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of [`PRINTED`] (decision 0279).
const PRINTED_ID: &str = "C-SECRET-1";

/// The crates the rules read: every one.
const PLACES: &[&str] = &["crates/"];

/// What holds a secret past a function, as a finding says it.
const HOLDERS: &str = "atomos_secret::SecretBox, SecretString, Bytes or Key";

/// A place that breaks a rule in a file: its line, its column, and what is
/// wrong there.
pub(crate) type Place = (usize, usize, String);

/// §5d.48.
pub(crate) const PRINTED: Rule = Rule {
    id: PRINTED_ID,
    statement: "no secret printed: no derived Debug prints a field that holds a secret as plain \
            text or bytes",
    verifies: &[],
    // A security invariant (decision 0279): no secret printed by a
    // derived `Debug`, the property of §5d.48 itself.
    class: Class::Security,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Rust,
    check: printed,
    breakers: Cases::of(&[
        Breaker {
            name: "a private key held as text",
            files: &[(
                "crates/atomos-engine/src/peers.rs",
                "#[derive(Debug, Clone)]\npub struct Joining { pub private: String, pub port: u16 }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/src/peers.rs",
                line: 2,
                says: "the field private of Joining is named as a secret",
            }]),
        },
        Breaker {
            name: "a key held as bytes",
            files: &[(
                "crates/atomos-pooler/src/engine/session.rs",
                "#[derive(Debug)]\npub(crate) struct Session { pub(crate) process: u32, pub(crate) key: Vec<u8> }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-pooler/src/engine/session.rs",
                line: 2,
                says: "the field key of Session is named as a secret",
            }]),
        },
        Breaker {
            name: "a struct of one field named for its secret",
            files: &[(
                "crates/atomos-feeds/src/feed.rs",
                "#[derive(Clone, Debug)]\npub struct Password(String);",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-feeds/src/feed.rs",
                line: 2,
                says: "the field 0 of Password is named as a secret",
            }]),
        },
        Breaker {
            name: "an Authorization header's value",
            files: &[(
                "crates/atomos-testd/src/provider.rs",
                "#[derive(Debug)]\nenum Update { Dyndns2 { path: String, authorization: String } }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-testd/src/provider.rs",
                line: 2,
                says: "the field authorization of Update::Dyndns2 is named as a secret",
            }]),
        },
        Breaker {
            name: "a variant of one field named for its secret",
            files: &[(
                "crates/atomos-dyndns/src/settings.rs",
                "#[derive(Debug)]\nenum Given { Name(String), Token(Box<str>) }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-dyndns/src/settings.rs",
                line: 2,
                says: "the field 0 of Given::Token is named as a secret",
            }]),
        },
        Breaker {
            name: "Debug derived by its full path",
            files: &[(
                "crates/atomos-engine/src/material.rs",
                "#[derive(Clone, ::core::fmt::Debug)]\nstruct Pair { secret: [u8; 32] }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/src/material.rs",
                line: 2,
                says: "the field secret of Pair is named as a secret",
            }]),
        },
        Breaker {
            name: "Debug derived under cfg_attr, nested",
            files: &[(
                "crates/atomos-engine/src/material.rs",
                "#[cfg_attr(unix, cfg_attr(feature = \"x\", derive(Clone, std::fmt::Debug)))]\n\
                 struct Pair { password: Option<&'static str> }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/src/material.rs",
                line: 2,
                says: "the field password of Pair is named as a secret",
            }]),
        },
        Breaker {
            name: "a union's field",
            files: &[(
                "crates/atomos-engine/src/material.rs",
                "#[derive(Debug)]\nunion Held { psk: [u8; 32], number: u64 }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/src/material.rs",
                line: 2,
                says: "the field psk of Held is named as a secret",
            }]),
        },
        Breaker {
            name: "a struct written in a function's body",
            files: &[(
                "crates/atomos-engine/src/material.rs",
                "fn f() { #[derive(Debug)] struct Pair { secret_key: Box<[u8]> } }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/src/material.rs",
                line: 1,
                says: "the field secret_key of Pair is named as a secret",
            }]),
        },
        Breaker {
            name: "a secret held as the system's string, and in a lock",
            files: &[(
                "crates/atomos-pppoe/src/session.rs",
                "#[derive(Debug)]\nstruct Session {\n    password: std::ffi::CString,\n    \
                 token: Mutex<Option<String>>,\n}",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-pppoe/src/session.rs",
                    line: 3,
                    says: "the field password of Session is named as a secret",
                },
                Expected {
                    path: "crates/atomos-pppoe/src/session.rs",
                    line: 4,
                    says: "the field token of Session is named as a secret",
                },
            ]),
        },
        Breaker {
            name: "a field of a build script's",
            files: &[(
                "crates/atomos-engine/build.rs",
                "fn main() {}\n#[derive(Debug)]\nstruct Signing { private_key: Vec<u8> }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/build.rs",
                line: 3,
                says: "the field private_key of Signing is named as a secret",
            }]),
        },
        Breaker {
            name: "a file that does not parse",
            files: &[("crates/atomos-engine/src/material.rs", "struct {")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/src/material.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "secrets held by the secret types",
            files: &[(
                "crates/atomos-engine/src/peers.rs",
                "use atomos_secret::{SecretBox, SecretString};\n#[derive(Debug)]\n\
                 pub struct Joining { private: SecretString, key: atomos_secret::Key, \
                 password: SecretBox<[u8]>, #[serde(default)] token: Option<atomos_secret::Bytes> }",
            )],
            links: &[],
        },
        Case {
            name: "types of their own, judged where they are written",
            files: &[(
                "crates/atomos-dyndns/src/settings.rs",
                "#[derive(Debug)]\nstruct Keeping { key: tsig::Key, pool: PoolKey, token: Token }",
            )],
            links: &[],
        },
        Case {
            name: "names that hold no secret",
            files: &[(
                "crates/atomos-scand/src/keys.rs",
                "#[derive(Debug)]\nstruct Shown { public_key: String, name: String, keyboard: \
                 String, private: bool, token: u32 }\n#[derive(Debug)]\nstruct Name(String);",
            )],
            links: &[],
        },
        Case {
            name: "keys and credentials named as text, called public, or looked up by",
            files: &[(
                "crates/atomos-keyring/src/give.rs",
                "#[derive(Debug)]\nenum Error { Ungiven { credential: String, key: Option<String> } }\n\
                 #[derive(Debug)]\npub struct Admitted {\n    /// Their Ed25519 public key.\n    \
                 pub key: [u8; 32],\n    key_name: String,\n    pin: [u8; 32],\n}\n\
                 #[derive(Debug)]\npub struct Key([u8; 32]);\n\
                 #[derive(Debug)]\npub struct SecretReference(String);\n\
                 #[derive(Debug)]\nenum Refusal { NoSecrets(String) }",
            )],
            links: &[],
        },
        Case {
            name: "a Debug written by hand, and no Debug at all",
            files: &[(
                "crates/atomos-feeds/src/feed.rs",
                "#[derive(Clone, PartialEq)]\npub struct Key(String);\n\
                 impl std::fmt::Debug for Key { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) \
                 -> std::fmt::Result { f.write_str(\"Key(<key>)\") } }\n\
                 #[derive(Debugger, fmt::Display)]\n#[cfg_attr(unix, derive(Clone), doc = \"x\")]\n\
                 #[derive(serde::Deserialize)]\n#[derive = \"Debug\"]\n#[derive(Debug!)]\n\
                 struct Typed { password: String }\nunion Raw { psk: [u8; 32], number: u64 }",
            )],
            links: &[],
        },
        Case {
            name: "the tests",
            files: &[
                (
                    "crates/atomos-feeds/src/feed.rs",
                    "#[cfg(test)]\nmod tests { #[derive(Debug)] struct Typed { password: String } }",
                ),
                (
                    "crates/atomos-feeds/tests/feed.rs",
                    "#[derive(Debug)]\nstruct Typed { password: String }",
                ),
            ],
            links: &[],
        },
    ]),
};

/// Every field of a derived `Debug` in the code of the crates, outside the
/// tests, that would print a secret.
fn printed(tree: &Tree) -> Vec<Finding> {
    judged(tree, PRINTED_ID, &[], |file| {
        let mut reader = Printed { places: Vec::new() };
        reader.visit_file(file);
        reader.places
    })
}

/// What `judge` finds in each file of the crates' code under [`PLACES`] but
/// those under `exempt`, as findings of the rule whose id is `rule`; a file
/// that cannot be read is one.
fn judged(
    tree: &Tree,
    rule: &'static str,
    exempt: &[&str],
    judge: fn(&syn::File) -> Vec<Place>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        if !is_production(path) || exempt.iter().any(|place| path.starts_with(place)) {
            continue;
        }
        match syntax::read(path, bytes, rule) {
            Err(finding) => findings.push(finding),
            Ok(file) => {
                findings.extend(
                    judge(&file)
                        .into_iter()
                        .map(|(line, column, message)| Finding {
                            path: path.to_owned(),
                            line,
                            column,
                            rule,
                            message,
                        }),
                );
            }
        }
    }
    findings
}

/// The attributes of `item`; none for an item the parser keeps as tokens.
fn attributes(item: &syn::Item) -> Option<&[syn::Attribute]> {
    match item {
        syn::Item::Const(item) => Some(&item.attrs),
        syn::Item::Enum(item) => Some(&item.attrs),
        syn::Item::ExternCrate(item) => Some(&item.attrs),
        syn::Item::Fn(item) => Some(&item.attrs),
        syn::Item::ForeignMod(item) => Some(&item.attrs),
        syn::Item::Impl(item) => Some(&item.attrs),
        syn::Item::Macro(item) => Some(&item.attrs),
        syn::Item::Mod(item) => Some(&item.attrs),
        syn::Item::Static(item) => Some(&item.attrs),
        syn::Item::Struct(item) => Some(&item.attrs),
        syn::Item::Trait(item) => Some(&item.attrs),
        syn::Item::TraitAlias(item) => Some(&item.attrs),
        syn::Item::Type(item) => Some(&item.attrs),
        syn::Item::Union(item) => Some(&item.attrs),
        syn::Item::Use(item) => Some(&item.attrs),
        _ => None,
    }
}

/// Whether `item` is a test's.
pub(crate) fn is_tests(item: &syn::Item) -> bool {
    attributes(item).is_some_and(is_test)
}

/// Whether `attributes` derive the trait `name`: a `derive` that lists a
/// path ending in `name`, written alone or under a `cfg_attr`, nested or
/// not -- `Debug` here, `Error` for rule 57's errors.
pub(crate) fn derives(attributes: &[syn::Attribute], name: &str) -> bool {
    attributes.iter().any(|attribute| {
        let syn::Meta::List(list) = &attribute.meta else {
            return false;
        };
        if attribute.path().is_ident("derive") {
            lists(list.tokens.clone(), name)
        } else {
            attribute.path().is_ident("cfg_attr") && derived_within(list.tokens.clone(), name)
        }
    })
}

/// Whether a derive's list, `tokens`, names a path that ends in `name`.
fn lists(tokens: proc_macro2::TokenStream, name: &str) -> bool {
    syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated
        .parse2(tokens)
        .is_ok_and(|paths| {
            paths
                .iter()
                .any(|path| path.segments.last().is_some_and(|last| last.ident == name))
        })
}

/// Whether a `cfg_attr`'s `tokens` hold a `derive(..)` that lists `name`,
/// at any depth.
fn derived_within(tokens: proc_macro2::TokenStream, name: &str) -> bool {
    let mut derive = false;
    for token in tokens {
        match token {
            proc_macro2::TokenTree::Ident(ident) => derive = ident == "derive",
            proc_macro2::TokenTree::Group(group) => {
                if (derive && lists(group.stream(), name)) || derived_within(group.stream(), name) {
                    return true;
                }
                derive = false;
            }
            proc_macro2::TokenTree::Punct(_) | proc_macro2::TokenTree::Literal(_) => {
                derive = false;
            }
        }
    }
    false
}

/// The words of a name, lower case: split at each `_` and where a capital
/// starts a word -- `private_key`, `PrivateKey` and `PSKKey` alike.
fn words(name: &str) -> Vec<String> {
    let characters: Vec<char> = name.strip_prefix("r#").unwrap_or(name).chars().collect();
    let mut words = Vec::new();
    let mut word = String::new();
    for (index, character) in characters.iter().enumerate() {
        let previous = index
            .checked_sub(1)
            .and_then(|before| characters.get(before));
        let next_lower = characters
            .get(index + 1)
            .is_some_and(|next| next.is_lowercase());
        let starts = character.is_uppercase()
            && previous.is_some_and(|previous| !previous.is_uppercase() || next_lower);
        if (starts || *character == '_') && !word.is_empty() {
            words.push(std::mem::take(&mut word).to_lowercase());
        }
        if *character != '_' {
            word.push(*character);
        }
    }
    if !word.is_empty() {
        words.push(word.to_lowercase());
    }
    words
}

/// Whether `words` hold a word of `lexicon`, or its plural.
fn has(words: &[String], lexicon: &[&str]) -> bool {
    words.iter().any(|word| {
        lexicon
            .iter()
            .any(|entry| word == entry || word.strip_suffix('s') == Some(*entry))
    })
}

/// The words of the documentation among `attributes`, lower case.
fn documented(attributes: &[syn::Attribute]) -> Vec<String> {
    let mut words = Vec::new();
    for attribute in attributes {
        if let syn::Meta::NameValue(pair) = &attribute.meta
            && attribute.path().is_ident("doc")
            && let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(text),
                ..
            }) = &pair.value
        {
            words.extend(
                text.value()
                    .split(|character: char| !character.is_alphanumeric())
                    .filter(|word| !word.is_empty())
                    .map(str::to_lowercase),
            );
        }
    }
    words
}

/// Whether a field whose name is `words` -- its own where it is `named`,
/// its owner's otherwise -- documented in `documentation`, holds a secret
/// as `kind` plainly: the words read by the workspace's one list of them
/// (`atomos_secret_patterns::names`), a secret's held as text or bytes, key
/// material only as bytes, by its own name, and where its documentation
/// calls it public only if it names a secret too.
fn is_secret(words: &[String], named: bool, documentation: &[String], kind: &syn::Type) -> bool {
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    match naming(&words) {
        Naming::Secret => is_plain(kind),
        Naming::Material => {
            named
                && carries(kind, Carrier::Bytes)
                && (!has(documentation, &["public"]) || has(documentation, SECRET_WORDS))
        }
        Naming::Neither => false,
    }
}

/// What a plain carrier carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Carrier {
    /// Text: `String`, `str`, `CString`, `CStr`, `OsString`, `OsStr`.
    Text,
    /// Bytes: `Vec<u8>`, `[u8; N]`, `[u8]`.
    Bytes,
}

/// Whether `kind` is `u8`.
fn is_byte(kind: &syn::Type) -> bool {
    matches!(kind, syn::Type::Path(path) if path.qself.is_none() && path.path.is_ident("u8"))
}

/// Whether `kind` is a plain carrier of text or bytes ([`carries`]).
fn is_plain(kind: &syn::Type) -> bool {
    carries(kind, Carrier::Text) || carries(kind, Carrier::Bytes)
}

/// Whether `kind` carries `carrier` plainly: `String`, `str` and the
/// system's own strings -- `CString`, `CStr`, `OsString`, `OsStr` -- text,
/// `Vec<u8>`, `[u8; N]` and `[u8]` bytes, and one of them in an `Option`,
/// a `Vec`, a `Box`, an `Arc`, an `Rc`, a `Cow`, or a `Mutex`, an `RwLock`
/// or a `RefCell`, whose derived `Debug` prints what it holds, behind a
/// reference, in a tuple or an array.
fn carries(kind: &syn::Type, carrier: Carrier) -> bool {
    match kind {
        syn::Type::Path(path) if path.qself.is_none() => path
            .path
            .segments
            .last()
            .is_some_and(|last| carried_by(last, carrier)),
        syn::Type::Reference(reference) => carries(&reference.elem, carrier),
        syn::Type::Array(array) => carried_in(&array.elem, carrier),
        syn::Type::Slice(slice) => carried_in(&slice.elem, carrier),
        syn::Type::Tuple(tuple) => tuple.elems.iter().any(|kind| carries(kind, carrier)),
        syn::Type::Paren(inner) => carries(&inner.elem, carrier),
        _ => false,
    }
}

/// Whether a sequence of `element`s carries `carrier`: bytes where they are
/// `u8`, and what each carries.
fn carried_in(element: &syn::Type, carrier: Carrier) -> bool {
    (carrier == Carrier::Bytes && is_byte(element)) || carries(element, carrier)
}

/// Whether the last segment of a type's path, `segment`, carries `carrier`
/// plainly ([`carries`]).
fn carried_by(segment: &syn::PathSegment, carrier: Carrier) -> bool {
    let arguments: Vec<&syn::Type> = match &segment.arguments {
        syn::PathArguments::AngleBracketed(arguments) => arguments
            .args
            .iter()
            .filter_map(|argument| match argument {
                syn::GenericArgument::Type(kind) => Some(kind),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    match segment.ident.to_string().as_str() {
        "CStr" | "CString" | "OsStr" | "OsString" | "String" | "str" => carrier == Carrier::Text,
        "Vec" => arguments.iter().any(|kind| carried_in(kind, carrier)),
        "Arc" | "Box" | "Cow" | "Mutex" | "Option" | "Rc" | "RefCell" | "RwLock" => {
            arguments.iter().any(|kind| carries(kind, carrier))
        }
        _ => false,
    }
}

/// Where a derived `Debug` would print a secret, read.
struct Printed {
    /// The places that break the rule.
    places: Vec<Place>,
}

impl Printed {
    /// The fields of `owner`, each judged: a named one by its name, one
    /// without by `named_as`, its struct's or its variant's name.
    fn fields<'a>(
        &mut self,
        owner: &str,
        named_as: &syn::Ident,
        fields: impl IntoIterator<Item = &'a syn::Field>,
    ) {
        for (index, field) in fields.into_iter().enumerate() {
            let (name, ident) = match &field.ident {
                Some(ident) => (ident.to_string(), ident),
                None => (index.to_string(), named_as),
            };
            let words = words(&ident.to_string());
            let documentation = documented(&field.attrs);
            if !is_secret(&words, field.ident.is_some(), &documentation, &field.ty) {
                continue;
            }
            let message = format!(
                "the field {name} of {owner} is named as a secret and holds it as plain text or \
                 bytes, which the derived Debug prints; hold it in {HOLDERS}, whose Debug \
                 withholds it, or write the Debug by hand"
            );
            let (line, column) = syntax::place(ident.span());
            self.places.push((line, column, message));
        }
    }
}

impl<'ast> Visit<'ast> for Printed {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if !is_tests(item) {
            syn::visit::visit_item(self, item);
        }
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        if derives(&item.attrs, "Debug") {
            self.fields(&item.ident.to_string(), &item.ident, &item.fields);
        }
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        if derives(&item.attrs, "Debug") {
            for variant in &item.variants {
                let owner = format!("{}::{}", item.ident, variant.ident);
                self.fields(&owner, &variant.ident, &variant.fields);
            }
        }
    }

    fn visit_item_union(&mut self, item: &'ast syn::ItemUnion) {
        if derives(&item.attrs, "Debug") {
            self.fields(&item.ident.to_string(), &item.ident, &item.fields.named);
        }
    }
}

/// Where each breaker of a rule is found, as its own test holds it: the
/// breaker's name, and each of its findings' path, line, column and how its
/// message starts.
#[cfg(test)]
pub(crate) type Planted = (
    &'static str,
    &'static [(&'static str, usize, usize, &'static str)],
);

/// Each breaker of `rule` found at exactly the places `planted` names, in
/// their order, for what it breaks: a breaker's test names the place and
/// the thing it plants, never only that something was found.
#[cfg(test)]
pub(crate) fn assert_planted(rule: &Rule, planted: &[Planted]) {
    assert_eq!(rule.breakers.all().len(), planted.len(), "{}", rule.id);
    for (breaker, (name, places)) in rule.breakers.all().iter().zip(planted) {
        assert_eq!(breaker.name, *name, "{}", rule.id);
        let found = (rule.check)(&breaker.tree());
        assert_eq!(found.len(), places.len(), "{name}: {found:?}");
        for (finding, (path, line, column, starts)) in found.iter().zip(*places) {
            assert_eq!(
                (finding.path.as_str(), finding.line, finding.column),
                (*path, *line, *column),
                "{name}: {finding:?}"
            );
            assert!(finding.message.starts_with(starts), "{name}: {finding:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Carrier, PRINTED, Planted, assert_planted, carries, derives, documented, is_plain,
        is_secret, is_tests, words,
    };
    use crate::{Rule, Tree};

    /// What `rule` finds in a tree of one file, `text` at `path`: each
    /// finding's line, column and message.
    fn found(rule: &Rule, path: &str, text: &str) -> Vec<(usize, usize, String)> {
        let mut tree = Tree::new();
        tree.insert(path, text);
        (rule.check)(&tree)
            .into_iter()
            .map(|finding| (finding.line, finding.column, finding.message))
            .collect()
    }

    /// `text`, read as a type.
    fn kind(text: &str) -> syn::Type {
        syn::parse_str(text).expect("a type")
    }

    /// `name` split into words, and `text` into lower case words.
    fn named(name: &str, text: &str) -> (Vec<String>, Vec<String>) {
        (
            words(name),
            text.split(' ').map(str::to_lowercase).collect(),
        )
    }

    #[test]
    fn a_finding_of_each_rule_names_its_place_and_what_to_do() {
        let said = |rule: &Rule, case: usize| -> Vec<String> {
            (rule.check)(&rule.breakers.all()[case].tree())
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            said(&PRINTED, 0),
            [
                "crates/atomos-engine/src/peers.rs:2:26: the field private of Joining is named as \
                 a secret and holds it as plain text or bytes, which the derived Debug prints; \
                 hold it in atomos_secret::SecretBox, SecretString, Bytes or Key, whose Debug \
                 withholds it, or write the Debug by hand (C-SECRET-1)"
            ]
        );
    }

    /// Where each breaker of each rule is found: its name, and each of its
    /// findings' path, line, column and how its message starts -- the
    /// field it plants, by its name and its owner's.
    const FOUND_AT: &[Planted] = &[
        (
            "a private key held as text",
            &[(
                "crates/atomos-engine/src/peers.rs",
                2,
                26,
                "the field private of Joining is named as a secret",
            )],
        ),
        (
            "a key held as bytes",
            &[(
                "crates/atomos-pooler/src/engine/session.rs",
                2,
                65,
                "the field key of Session is named as a secret",
            )],
        ),
        (
            "a struct of one field named for its secret",
            &[(
                "crates/atomos-feeds/src/feed.rs",
                2,
                12,
                "the field 0 of Password is named as a secret",
            )],
        ),
        (
            "an Authorization header's value",
            &[(
                "crates/atomos-testd/src/provider.rs",
                2,
                39,
                "the field authorization of Update::Dyndns2 is named as a secret",
            )],
        ),
        (
            "a variant of one field named for its secret",
            &[(
                "crates/atomos-dyndns/src/settings.rs",
                2,
                28,
                "the field 0 of Given::Token is named as a secret",
            )],
        ),
        (
            "Debug derived by its full path",
            &[(
                "crates/atomos-engine/src/material.rs",
                2,
                15,
                "the field secret of Pair is named as a secret",
            )],
        ),
        (
            "Debug derived under cfg_attr, nested",
            &[(
                "crates/atomos-engine/src/material.rs",
                2,
                15,
                "the field password of Pair is named as a secret",
            )],
        ),
        (
            "a union's field",
            &[(
                "crates/atomos-engine/src/material.rs",
                2,
                14,
                "the field psk of Held is named as a secret",
            )],
        ),
        (
            "a struct written in a function's body",
            &[(
                "crates/atomos-engine/src/material.rs",
                1,
                41,
                "the field secret_key of Pair is named as a secret",
            )],
        ),
        (
            "a secret held as the system's string, and in a lock",
            &[
                (
                    "crates/atomos-pppoe/src/session.rs",
                    3,
                    5,
                    "the field password of Session is named as a secret",
                ),
                (
                    "crates/atomos-pppoe/src/session.rs",
                    4,
                    5,
                    "the field token of Session is named as a secret",
                ),
            ],
        ),
        (
            "a field of a build script's",
            &[(
                "crates/atomos-engine/build.rs",
                3,
                18,
                "the field private_key of Signing is named as a secret",
            )],
        ),
        (
            "a file that does not parse",
            &[(
                "crates/atomos-engine/src/material.rs",
                0,
                0,
                "is no Rust the rule can read",
            )],
        ),
    ];

    #[test]
    fn each_breaker_is_found_at_the_field_it_plants_for_what_it_breaks() {
        assert_planted(&PRINTED, FOUND_AT);
    }

    #[test]
    fn a_test_s_item_of_every_kind_is_known_by_its_attribute() {
        // Equivalence classes of syn's items: each kind that carries
        // attributes is a test's under `#[cfg(test)]`, and one the parser
        // keeps as tokens is none (the oracle is the attribute written).
        for item in [
            "const C: u8 = 0;",
            "enum E { A }",
            "extern crate alloc;",
            "fn f() {}",
            "extern \"C\" {}",
            "impl T {}",
            "m! {}",
            "mod inner {}",
            "static S: u8 = 0;",
            "struct S;",
            "trait U {}",
            "trait V = Clone;",
            "type W = u8;",
            "union X { x: u8 }",
            "use std::fmt;",
        ] {
            let tested: syn::Item =
                syn::parse_str(&format!("#[cfg(test)] {item}")).expect("an item");
            assert!(is_tests(&tested), "{item}");
            let plain: syn::Item = syn::parse_str(item).expect("an item");
            assert!(!is_tests(&plain), "{item}");
        }
        let verbatim = syn::Item::Verbatim(proc_macro2::TokenStream::new());
        assert!(!is_tests(&verbatim));
    }

    #[test]
    fn a_plain_carrier_is_text_or_bytes_in_the_containers_and_nothing_else() {
        for text in [
            "String",
            "std::string::String",
            "&'a str",
            "Box<str>",
            "Cow<'a, str>",
            "Option<String>",
            "Vec<String>",
            "Arc<str>",
            "Rc<String>",
            "(u16, String)",
            "[String; 2]",
            "(String)",
            "&[&str]",
            "std::ffi::CString",
            "&'a CStr",
            "OsString",
            "Box<OsStr>",
            "Mutex<String>",
            "std::sync::RwLock<Option<String>>",
            "RefCell<Box<str>>",
        ] {
            let kind = kind(text);
            assert!(carries(&kind, Carrier::Text), "{text}");
            assert!(!carries(&kind, Carrier::Bytes), "{text}");
        }
        for text in [
            "Vec<u8>",
            "[u8; 32]",
            "&'a [u8]",
            "Box<[u8]>",
            "Cow<'a, [u8]>",
            "Option<Vec<u8>>",
            "Vec<Vec<u8>>",
            "(u16, [u8; 4])",
            "Mutex<Vec<u8>>",
            "Arc<RwLock<[u8; 32]>>",
            "RefCell<Vec<u8>>",
        ] {
            let kind = kind(text);
            assert!(carries(&kind, Carrier::Bytes), "{text}");
            assert!(!carries(&kind, Carrier::Text), "{text}");
        }
        for text in [
            "u8",
            "Option<u8>",
            "Vec<u16>",
            "[u16; 4]",
            "PoolKey",
            "tsig::Key",
            "SecretString",
            "SecretBox<str>",
            "<T as Trait>::Text",
            "dyn Fn(String)",
            "fn(String)",
            "HashMap<String, String>",
            "*const u8",
            "Vec<T>",
            "Cow<'a, Path>",
            "Mutex<u64>",
            "RefCell<PathBuf>",
            "Cell<u8>",
        ] {
            assert!(!is_plain(&kind(text)), "{text}");
        }
    }

    #[test]
    fn a_name_is_split_into_its_words_at_underscores_and_capitals() {
        for (name, said) in [
            ("private_key", &["private", "key"][..]),
            ("PrivateKey", &["private", "key"]),
            ("PSKKey", &["psk", "key"]),
            ("HTTPServer", &["http", "server"]),
            ("Ed25519Key", &["ed25519", "key"]),
            ("r#type", &["type"]),
            ("__held_", &["held"]),
            ("", &[]),
        ] {
            assert_eq!(words(name), said, "{name}");
        }
    }

    #[test]
    fn the_lexicon_finds_the_secrets_measured_and_clears_the_rest() {
        // The repository's secrets, as measured: a WireGuard private key, a
        // PostgreSQL cancel key, a TSIG secret, an Authorization header, a
        // PAP password; and the forms a type or a variant names one by.
        for (name, field, documentation, carrier) in [
            ("private", true, "the device's private half", "String"),
            ("key", true, "the cancel key's bytes", "Vec<u8>"),
            (
                "key",
                true,
                "the key: four bytes in protocol 3.0",
                "&'a [u8]",
            ),
            ("secret", true, "the key's secret, hex", "String"),
            ("authorization", true, "", "String"),
            ("password", true, "the password", "&'a [u8]"),
            ("credential", true, "", "Vec<u8>"),
            (
                "key",
                true,
                "the private key; its public half goes to the peer",
                "[u8; 32]",
            ),
            ("secrets", true, "", "Vec<String>"),
            ("token", true, "", "OsString"),
            ("Password", false, "", "String"),
            ("Token", false, "", "Box<str>"),
        ] {
            let (words, documentation) = named(name, documentation);
            assert!(
                is_secret(&words, field, &documentation, &kind(carrier)),
                "{name}: {carrier}"
            );
        }
        // What the measurement found that is none: a key or a credential
        // as text -- a setting's, a map's, an entry's or a credential's
        // name -- a public key, a key things are looked up by, a pin of a
        // digest, a reference to a secret, its absence, and no carrier.
        for (name, field, documentation, carrier) in [
            ("key", true, "", "String"),
            ("credential", true, "", "&'a str"),
            ("key", true, "their ed25519 public key.", "[u8; 32]"),
            ("Key", false, "", "[u8; 32]"),
            ("pin", true, "", "[u8; 32]"),
            ("SecretReference", false, "", "String"),
            ("NoSecrets", false, "", "String"),
            ("key_name", true, "", "String"),
            ("public_key", true, "", "Vec<u8>"),
            ("private", true, "", "bool"),
            ("name", true, "", "String"),
            ("keys", true, "the currently pressed keys", "Vec<u8>"),
            ("handle_token", true, "", "String"),
            ("passwd", true, "the user database's file", "String"),
            ("pwd", true, "", "PathBuf"),
        ] {
            let (words, documentation) = named(name, documentation);
            assert!(
                !is_secret(&words, field, &documentation, &kind(carrier)),
                "{name}: {carrier}"
            );
        }
    }

    #[test]
    fn a_field_s_documentation_is_read_as_its_words() {
        let item: syn::ItemStruct = syn::parse_str(
            "struct S {\n    /// A public key, Ed25519's.\n    #[serde(rename = \"k\")]\n    \
             #[doc = concat!(\"x\")]\n    key: Vec<u8>,\n}",
        )
        .expect("a struct");
        let field = item.fields.iter().next().expect("a field");
        assert_eq!(
            documented(&field.attrs),
            ["a", "public", "key", "ed25519", "s"]
        );
    }

    #[test]
    fn debug_is_derived_by_any_path_and_under_a_conditional_attribute() {
        let derived = |source: &str| {
            let item: syn::ItemStruct =
                syn::parse_str(&format!("{source} struct S;")).expect("a struct");
            derives(&item.attrs, "Debug")
        };
        for source in [
            "#[derive(Debug)]",
            "#[derive(Clone, core::fmt::Debug)]",
            "#[cfg_attr(unix, derive(Debug))]",
            "#[cfg_attr(a, cfg_attr(b, derive(Debug)))]",
        ] {
            assert!(derived(source), "{source}");
        }
        for source in [
            "",
            "#[inline]",
            "#[derive = \"Debug\"]",
            "#[derive(Debug!)]",
            "#[derive(Debugger)]",
            "#[serde(Debug)]",
            "#[cfg_attr(Debug, derive(Clone))]",
            "#[cfg_attr(unix, derive)]",
            "#[cfg_attr(feature = \"derive\", inline)]",
        ] {
            assert!(!derived(source), "{source}");
        }
    }

    #[test]
    fn a_field_is_named_by_its_own_name_or_by_its_owner_s() {
        let text = "#[derive(Debug)]\nstruct Pair(String, u8);\n#[derive(Debug)]\n\
                    enum Given { Psk([u8; 32]), Plain { token: String, port: u16 }, Unit }\n\
                    #[derive(Clone)]\nstruct Quiet { password: String }\n\
                    #[cfg(test)]\n#[derive(Debug)]\nstruct Tested { password: String }";
        let line = text.lines().nth(3).expect("the enum");
        let column = |name: &str| line.find(name).expect("named") + 1;
        let found = found(&PRINTED, "crates/atomos-dyndns/src/given.rs", text);
        let places: Vec<(usize, usize)> = found
            .iter()
            .map(|(line, column, _)| (*line, *column))
            .collect();
        assert_eq!(places, [(4, column("Psk")), (4, column("token"))]);
        assert!(
            found[0]
                .2
                .starts_with("the field 0 of Given::Psk is named as a secret")
        );
        assert!(
            found[1]
                .2
                .starts_with("the field token of Given::Plain is named as a secret")
        );
    }
}
