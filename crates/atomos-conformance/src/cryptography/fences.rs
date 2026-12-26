// SPDX-License-Identifier: Apache-2.0

//! The one cryptography crate's three fences (CONTRIBUTING §4, "The one
//! cryptography crate"; decisions 0074 and 0261), read from the manifests
//! and the Rust a commit holds.
//!
//! [`OPENSSL`], C-CRYPTO-1: the packages that depend on `atomos-openssl`,
//! OpenSSL's binding, are exactly [`BINDERS`] -- `atomos-cryptography` --
//! in every table of dependencies of every member's manifest and of the
//! fuzz targets', a target's included, under whatever key the package is
//! given and whether the entry is its own or its workspace's -- the root's
//! for a member and the root itself, the fuzz targets' own for theirs. A
//! table
//! matched to the tree (class P): a second dependent is found, and so is
//! the policy without its binding. A workspace without the binding -- no
//! manifest of it, as a test's repository of the driver's own holds none,
//! and as the deps stage's binding job passes it -- has nothing to fence;
//! one whose crates name the binding without holding it, taken out or
//! renamed, is refused.
//!
//! [`AUDIT`], C-CRYPTO-2: the TLS checker's handshake --
//! `atomos-cryptography`'s module `tls::audit` under its feature `audit`,
//! which offers what the policy refuses (OpenSSL's security level nought,
//! TLS 1.0 and 1.1) -- is reached by [`AUDITOR`] alone, `atomos-testd`: no
//! other package enables the feature, by its dependency's features or a
//! feature of its own, no feature of the policy's but `audit` itself turns
//! it on -- `default` among them, which would turn it on for every
//! dependent -- and no other package's Rust names the module. An
//! absence that is the security property itself (class S, decision 0279):
//! a second crate that could speak below the policy is exactly the hole the
//! feature fences, and nothing a crate holds says so positively. The Rust
//! is read as tokens -- a macro's body too, comments and literals not, a
//! raw identifier (`r#tls`) by its word -- so that each way to name the
//! module is seen: the path `tls::audit`; a group under `tls::`, at any
//! depth, an element of which begins with `audit`, `*` or a macro's
//! metavariable; `tls::*` and `tls::$x`; and `tls` imported under another
//! name (`tls as t`, `tls::{self as t}`), whose paths this reading would
//! not see. A file whose text never says `tls` is not read: a path to the
//! module says it, and so does the alias or glob that could hide one,
//! where it is made. A group under `tls::` that names `audit` beneath a
//! module of its own is found as well: no module of `tls` has one, and the
//! rule fails closed rather than follow the tree of a `use`.
//!
//! [`PROBE`], C-CRYPTO-3: `atomos-cryptography`'s feature `probe`, which
//! compiles `KeyKind::probe` -- a test's key of an algorithm it names, of
//! no row of the register of keys (roadmap M4.62) -- is turned on by a
//! dev-dependency alone: no entry of a table of dependencies a program is
//! built with (`[dependencies]`, `[build-dependencies]`, a target's) names
//! it, the workspace's entry they inherit included, no feature of a
//! package's names it under its dependency's key, and no feature of the
//! policy's but `probe` itself turns it on. An absence that is the security
//! property (class S): a program that could name a probe could make a key
//! the register does not hold.
//!
//! A manifest that is no TOML, or a Rust file that says `tls` and that no
//! lexer reads, is a finding (fail closed); groups are walked without recursion, so no depth of them
//! stops the rule. What the rules cannot see, said: a crate the
//! workspace's own `[patch]` or a path outside `crates/` brings in, which
//! §5's rule (every crate under `crates/` a member) and the locks' rules
//! hold; and a name a macro assembles from pieces (`paste`'s `[<au dit>]`),
//! which no crate of the workspace depends on.

use std::collections::BTreeMap;

use proc_macro2::{Delimiter, Span, TokenStream, TokenTree};

use crate::manifests::{self, Declared};
use crate::syntax::{self, is_punct};
use crate::unsafety::streams;
use crate::{Case, Class, Finding, Reach, Rule, Set, Tree};

/// C-CRYPTO-1's id.
const BOUNDARY: &str = "C-CRYPTO-1";

/// C-CRYPTO-2's id.
const AUDITED: &str = "C-CRYPTO-2";

/// C-CRYPTO-3's id.
const PROBED: &str = "C-CRYPTO-3";

/// The feature of [`POLICY`] that compiles a test's probe of an algorithm.
const PROBING: &str = "probe";

/// The tables of dependencies a program is built with: every one but a
/// test's.
const BUILT_WITH: [&str; 2] = ["dependencies", "build-dependencies"];

/// OpenSSL's binding (decision 0261).
const BINDING: &str = "atomos-openssl";

/// The crate that chooses cryptography (decision 0074).
const POLICY: &str = "atomos-cryptography";

/// The packages that depend on [`BINDING`]: the one row of data
/// C-CRYPTO-1 matches the tree to.
pub(crate) const BINDERS: &[&str] = &[POLICY];

/// The feature of [`POLICY`] that compiles the TLS checker's handshake.
const FEATURE: &str = "audit";

/// The one package that enables [`FEATURE`] and names `tls::audit`: the
/// test daemon, whose checker asks a server what it still takes.
pub(crate) const AUDITOR: &str = "atomos-testd";

/// The root manifest.
const ROOT: &str = "Cargo.toml";

/// The fuzz targets' manifest.
const FUZZ: &str = "fuzz/Cargo.toml";

/// The places C-CRYPTO-2 reads Rust under: every crate's, and the fuzz
/// targets'.
const RUST: &[&str] = &["crates/", "fuzz/targets/"];

/// The directories whose Rust may name `tls::audit`: the policy, which
/// defines it, and the auditor.
const NAMING: &[&str] = &["crates/atomos-cryptography/", "crates/atomos-testd/"];

/// A finding of `rule` at `path`.
fn finding(
    path: &str,
    (line, column): (usize, usize),
    rule: &'static str,
    message: String,
) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule,
        message,
    }
}

/// A manifest of the tree, read: its path, its package's name and what it
/// declares.
struct Manifest {
    path: String,
    name: String,
    declared: Vec<Declared>,
    built_with: Vec<Declared>,
    table: toml::Table,
}

impl Manifest {
    /// The manifest at `path`, its entries inherited from `inherited`, the
    /// `[workspace.dependencies]` of its workspace.
    fn of(path: &str, table: toml::Table, inherited: Option<&toml::Table>) -> Self {
        Self {
            path: path.to_owned(),
            name: manifests::package_name(&table).unwrap_or(path).to_owned(),
            declared: manifests::declared(&table, inherited),
            built_with: manifests::declared_in(&table, inherited, &BUILT_WITH),
            table,
        }
    }
}

/// The `[workspace.dependencies]` of a manifest, if it has them.
fn workspace_dependencies(manifest: &toml::Table) -> Option<&toml::Table> {
    manifest
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml::Value::as_table)
}

/// The manifest at `path`, where the tree has one, read for `rule`; what
/// cannot be read pushed to `found`.
fn read(
    tree: &Tree,
    path: &str,
    rule: &'static str,
    found: &mut Vec<Finding>,
) -> Option<toml::Table> {
    tree.file(path)?;
    manifests::toml_of(tree, path, rule)
        .map_err(|unread| found.push(unread))
        .ok()
}

/// Every manifest of a package the tree holds, read for `rule`: each
/// crate's under `crates/` and the root's, if it is a package's too, with
/// the root's `[workspace.dependencies]` their entries inherit; and the
/// fuzz targets', with their own workspace's. What cannot be read is
/// pushed to `found`.
fn read_manifests(tree: &Tree, rule: &'static str, found: &mut Vec<Finding>) -> Vec<Manifest> {
    let root = read(tree, ROOT, rule, found);
    let inherited = root.as_ref().and_then(workspace_dependencies);
    let mut read_all: Vec<Manifest> = manifests::crate_manifests(tree)
        .into_iter()
        .filter_map(|path| {
            read(tree, path, rule, found).map(|table| Manifest::of(path, table, inherited))
        })
        .collect();
    if let Some(root) = root.as_ref().filter(|root| root.contains_key("package")) {
        read_all.push(Manifest::of(ROOT, root.clone(), inherited));
    }
    if let Some(fuzz) = read(tree, FUZZ, rule, found) {
        let own = workspace_dependencies(&fuzz).cloned();
        read_all.push(Manifest::of(FUZZ, fuzz, own.as_ref()));
    }
    read_all
}

/// C-CRYPTO-1: the dependents of [`BINDING`] are [`BINDERS`].
fn bound(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let read = read_manifests(tree, BOUNDARY, &mut found);
    let dependents: BTreeMap<&str, &str> = read
        .iter()
        .filter(|manifest| {
            manifest
                .declared
                .iter()
                .any(|entry| entry.package == BINDING)
        })
        .map(|manifest| (manifest.name.as_str(), manifest.path.as_str()))
        .collect();
    let held = read.iter().any(|manifest| manifest.name == BINDING);
    for (name, path) in &dependents {
        if !held {
            found.push(finding(
                path,
                (0, 0),
                BOUNDARY,
                format!(
                    "{name} depends on {BINDING}, which no manifest of the tree is: OpenSSL's \
                     binding taken out or renamed while a crate names it (decision 0261)"
                ),
            ));
        } else if !BINDERS.contains(name) {
            found.push(finding(
                path,
                (0, 0),
                BOUNDARY,
                format!(
                    "{name} depends on {BINDING}, OpenSSL's binding: {POLICY} alone binds \
                     OpenSSL (decision 0261); ask it for what the crate needs"
                ),
            ));
        }
    }
    if !held {
        // A workspace without the binding has nothing to fence.
        return found;
    }
    for binder in BINDERS {
        if !dependents.contains_key(binder) {
            let path = read
                .iter()
                .find(|manifest| manifest.name == *binder)
                .map_or(ROOT, |manifest| manifest.path.as_str());
            found.push(finding(
                path,
                (0, 0),
                BOUNDARY,
                format!(
                    "{binder} does not depend on {BINDING}: the dependents of OpenSSL's binding \
                     are {} (decision 0261)",
                    BINDERS.join(", ")
                ),
            ));
        }
    }
    found
}

/// Whether `manifest` enables [`POLICY`]'s [`FEATURE`]: in the features
/// of its dependency on it, or by a feature of its own that names it under
/// the key the dependency is given (`<key>/audit`, `<key>?/audit`).
fn enables(manifest: &Manifest) -> bool {
    enables_in(manifest, &manifest.declared, FEATURE)
}

/// Whether `manifest` enables [`POLICY`]'s `feature`: in the features of
/// an entry of `entries` on it, or by a feature of its own that names it
/// under any key the dependency is given (`<key>/<feature>`,
/// `<key>?/<feature>`).
fn enables_in(manifest: &Manifest, entries: &[Declared], feature: &str) -> bool {
    let keys: Vec<&str> = manifest
        .declared
        .iter()
        .filter(|entry| entry.package == POLICY)
        .map(|entry| entry.key.as_str())
        .collect();
    let by_entry = entries
        .iter()
        .any(|entry| entry.package == POLICY && entry.features.iter().any(|name| name == feature));
    let by_feature = manifest
        .table
        .get("features")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flat_map(toml::Table::values)
        .filter_map(toml::Value::as_array)
        .flatten()
        .filter_map(toml::Value::as_str)
        .any(|value| {
            keys.iter().any(|key| {
                value == format!("{key}/{feature}") || value == format!("{key}?/{feature}")
            })
        });
    by_entry || by_feature
}

/// A name a path may write as itself or raw: `tls` and `r#tls`.
type Word = (&'static str, &'static str);

/// The module's parent, `tls`.
const TLS: Word = ("tls", "r#tls");

/// The module, `audit`, named as its feature is.
const MODULE: Word = ("audit", "r#audit");

/// Whether `token` is the identifier `word`, written raw or not: compared
/// as proc-macro2 compares, with no string made for it.
fn is_word(token: Option<&TokenTree>, (word, raw): Word) -> bool {
    matches!(token, Some(TokenTree::Ident(ident)) if ident == word || ident == raw)
}

/// Whether `token` is the keyword `keyword`, which no raw identifier is.
fn is_keyword(token: Option<&TokenTree>, keyword: &str) -> bool {
    matches!(token, Some(TokenTree::Ident(ident)) if ident == keyword)
}

/// Whether `token` could stand for any name of a path: a glob, `*`, or the
/// `$` of a macro's metavariable.
fn is_any(token: Option<&TokenTree>) -> bool {
    is_punct(token, '*') || is_punct(token, '$')
}

/// Where `tokens` name `tls::audit`, or name `tls` so that a path of it
/// would not be seen: each place's span, every group read, a macro's body
/// among them.
fn named(tokens: TokenStream) -> Vec<Span> {
    let mut at = Vec::new();
    for stream in streams(tokens) {
        for (index, token) in stream.iter().enumerate() {
            if !is_word(Some(token), TLS) {
                continue;
            }
            let next = stream.get(index + 1);
            if is_keyword(next, "as") {
                at.push(token.span());
            } else if is_punct(next, ':') && is_punct(stream.get(index + 2), ':') {
                match stream.get(index + 3) {
                    Some(after) if is_word(Some(after), MODULE) || is_any(Some(after)) => {
                        at.push(after.span());
                    }
                    Some(TokenTree::Group(group))
                        if group.delimiter() == Delimiter::Brace && grouped(group.stream()) =>
                    {
                        at.push(group.span());
                    }
                    _ => {}
                }
            }
        }
    }
    at
}

/// Whether a group of a `use` under `tls::` names the module, at any depth
/// of it: an element that begins with `audit`, `*` or a macro's
/// metavariable, or `self` imported under another name.
fn grouped(group: TokenStream) -> bool {
    streams(group).iter().any(|tokens| {
        tokens.iter().enumerate().any(|(index, token)| {
            let begins = index == 0 || is_punct(tokens.get(index - 1), ',');
            (begins && (is_word(Some(token), MODULE) || is_any(Some(token))))
                || (is_keyword(Some(token), "self") && is_keyword(tokens.get(index + 1), "as"))
        })
    })
}

/// The features of [`POLICY`]'s own manifest, but [`FEATURE`] itself, that
/// turn [`FEATURE`] on.
fn turning_on(manifest: &Manifest) -> Vec<&str> {
    turning_on_feature(manifest, FEATURE)
}

/// The features of [`POLICY`]'s own manifest, but `feature` itself, that
/// turn `feature` on.
fn turning_on_feature<'m>(manifest: &'m Manifest, feature: &str) -> Vec<&'m str> {
    manifest
        .table
        .get("features")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flatten()
        .filter(|(name, values)| {
            name.as_str() != feature
                && values.as_array().is_some_and(|values| {
                    values.iter().any(|value| value.as_str() == Some(feature))
                })
        })
        .map(|(name, _)| name.as_str())
        .collect()
}

/// C-CRYPTO-2: [`AUDITOR`] alone enables and names the TLS checker's
/// handshake.
fn audited(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    for manifest in read_manifests(tree, AUDITED, &mut found) {
        if manifest.name == POLICY {
            for name in turning_on(&manifest) {
                found.push(finding(
                    &manifest.path,
                    (0, 0),
                    AUDITED,
                    format!(
                        "{POLICY}'s feature `{name}` turns on `{FEATURE}`, the TLS checker's \
                         handshake that offers what the policy refuses: {AUDITOR} alone may, \
                         by naming `{FEATURE}` itself (decisions 0074 and 0261)"
                    ),
                ));
            }
        }
        if manifest.name != AUDITOR && enables(&manifest) {
            found.push(finding(
                &manifest.path,
                (0, 0),
                AUDITED,
                format!(
                    "{} enables {POLICY}'s feature `{FEATURE}`, the TLS checker's handshake \
                     that offers what the policy refuses: {AUDITOR} alone may (decisions 0074 \
                     and 0261)",
                    manifest.name
                ),
            ));
        }
    }
    for (path, bytes) in tree.under(RUST) {
        // A file whose text never says `tls` names no path through it, and
        // makes no alias or glob that could hide one: each is said where it
        // is made. It is not lexed, the most of the time the rule takes.
        if !syntax::is_rust(path)
            || NAMING.iter().any(|place| path.starts_with(place))
            || !bytes
                .windows(TLS.0.len())
                .any(|window| window == TLS.0.as_bytes())
        {
            continue;
        }
        match syntax::lexed(path, bytes, AUDITED) {
            Ok((_, tokens)) => {
                found.extend(named(tokens).into_iter().map(|span| {
                    finding(
                        path,
                        syntax::place(span),
                        AUDITED,
                        format!(
                            "names {POLICY}'s tls::audit, the TLS checker's handshake: \
                             {AUDITOR} alone may (decisions 0074 and 0261)"
                        ),
                    )
                }));
            }
            Err(unread) => found.push(unread),
        }
    }
    found
}

/// C-CRYPTO-3: [`POLICY`]'s [`PROBING`] is turned on by a dev-dependency
/// alone.
fn probed(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    for manifest in read_manifests(tree, PROBED, &mut found) {
        if manifest.name == POLICY {
            for name in turning_on_feature(&manifest, PROBING) {
                found.push(finding(
                    &manifest.path,
                    (0, 0),
                    PROBED,
                    format!(
                        "{POLICY}'s feature `{name}` turns on `{PROBING}`, a test's key of no row \
                         of the register of keys: a dev-dependency alone may (roadmap M4.62)"
                    ),
                ));
            }
        }
        if enables_in(&manifest, &manifest.built_with, PROBING) {
            found.push(finding(
                &manifest.path,
                (0, 0),
                PROBED,
                format!(
                    "{} turns on {POLICY}'s feature `{PROBING}` where a program is built with \
                     it, a test's key of no row of the register of keys: a dev-dependency alone \
                     may (roadmap M4.62)",
                    manifest.name
                ),
            ));
        }
    }
    found
}

/// A workspace whose root inherits the binding and the policy.
const WORKSPACE: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\natomos-openssl = { path = \"crates/atomos-openssl\" }\natomos-cryptography = { path = \"crates/atomos-cryptography\" }\n",
);

/// The policy, binding OpenSSL as the workspace says.
const THE_POLICY: (&str, &str) = (
    "crates/atomos-cryptography/Cargo.toml",
    "[package]\nname = \"atomos-cryptography\"\n\n[dependencies]\natomos-openssl = { workspace = true }\n\n[features]\naudit = []\n",
);

/// The binding itself, which binds nothing of the workspace's.
const THE_BINDING: (&str, &str) = (
    "crates/atomos-openssl/Cargo.toml",
    "[package]\nname = \"atomos-openssl\"\n",
);

/// The test daemon, enabling the checker's handshake and naming it.
const THE_AUDITOR: (&str, &str) = (
    "crates/atomos-testd/Cargo.toml",
    "[package]\nname = \"atomos-testd\"\n\n[dependencies]\natomos-cryptography = { workspace = true, features = [\"audit\"] }\n",
);

/// The test daemon's code, which names the handshake.
const THE_AUDITOR_S_CODE: (&str, &str) = (
    "crates/atomos-testd/src/tls.rs",
    "use atomos_cryptography::tls::audit::{Met, handshake};\n",
);

/// The C-CRYPTO-1 rule.
pub(crate) const OPENSSL: Rule = Rule {
    id: BOUNDARY,
    paragraph: BOUNDARY,
    holds: "the packages that depend on atomos-openssl, OpenSSL's binding, are exactly atomos-cryptography (decision 0261)",
    // A table of one row matched to the tree (decision 0279).
    class: Class::Positive,
    set: Set::Deps,
    // The packages that link the binding, matched to the tree: a crate's
    // finding rests on every manifest and the lock (decision 0261).
    reach: Reach::Tree,
    places: &[ROOT, "crates/", FUZZ],
    check: bound,
    breakers: &[
        Case {
            name: "a second crate that inherits the binding",
            files: &[
                WORKSPACE,
                THE_POLICY,
                THE_BINDING,
                (
                    "crates/atomos-vault/Cargo.toml",
                    "[package]\nname = \"atomos-vault\"\n\n[dependencies]\natomos-openssl = { workspace = true }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a crate's tests that bind it under another key",
            files: &[
                WORKSPACE,
                THE_POLICY,
                THE_BINDING,
                (
                    "crates/atomos-vault/Cargo.toml",
                    "[package]\nname = \"atomos-vault\"\n\n[dev-dependencies]\nssl = { package = \"atomos-openssl\", path = \"../atomos-openssl\" }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a target's dependency on the binding",
            files: &[
                WORKSPACE,
                THE_POLICY,
                THE_BINDING,
                (
                    "crates/atomos-vault/Cargo.toml",
                    "[package]\nname = \"atomos-vault\"\n\n[target.'cfg(unix)'.dependencies]\natomos-openssl = { workspace = true }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the fuzz targets binding it",
            files: &[
                WORKSPACE,
                THE_POLICY,
                THE_BINDING,
                (
                    FUZZ,
                    "[package]\nname = \"atomos-fuzz\"\n\n[dependencies]\natomos-openssl = { path = \"../crates/atomos-openssl\" }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the policy without its binding",
            files: &[
                WORKSPACE,
                THE_BINDING,
                (
                    "crates/atomos-cryptography/Cargo.toml",
                    "[package]\nname = \"atomos-cryptography\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the auditor binding it beside the checker's handshake",
            files: &[
                WORKSPACE,
                THE_POLICY,
                THE_BINDING,
                (
                    "crates/atomos-testd/Cargo.toml",
                    "[package]\nname = \"atomos-testd\"\n\n[dependencies]\natomos-cryptography = { workspace = true, features = [\"audit\"] }\natomos-openssl = { workspace = true }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the binding taken out while the policy still names it",
            files: &[WORKSPACE, THE_POLICY],
            links: &[],
        },
        Case {
            name: "the binding renamed while the policy still names it",
            files: &[
                WORKSPACE,
                THE_POLICY,
                (
                    "crates/atomos-openssl/Cargo.toml",
                    "[package]\nname = \"atomos-ssl\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a manifest that is no TOML",
            files: &[
                WORKSPACE,
                THE_POLICY,
                THE_BINDING,
                ("crates/atomos-vault/Cargo.toml", "[package\n"),
            ],
            links: &[],
        },
        Case {
            name: "a root that is no TOML",
            files: &[(ROOT, "[workspace\n"), THE_POLICY, THE_BINDING],
            links: &[],
        },
        Case {
            name: "the root's own package binding it",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\natomos-openssl = { path = \"crates/atomos-openssl\" }\n\n[package]\nname = \"atomos\"\n\n[dependencies]\natomos-openssl = { workspace = true }\n",
                ),
                THE_POLICY,
                THE_BINDING,
            ],
            links: &[],
        },
        Case {
            name: "the fuzz targets inheriting it from their own workspace under another key",
            files: &[
                WORKSPACE,
                THE_POLICY,
                THE_BINDING,
                (
                    FUZZ,
                    "[package]\nname = \"atomos-fuzz\"\n\n[workspace]\nmembers = [\".\"]\n\n[workspace.dependencies]\nssl = { package = \"atomos-openssl\", path = \"../crates/atomos-openssl\" }\n\n[dependencies]\nssl = { workspace = true }\n",
                ),
            ],
            links: &[],
        },
    ],
    passers: &[
        Case {
            name: "a workspace without the binding, which has nothing to fence",
            files: &[
                (ROOT, "[workspace]\nmembers = [\"crates/*\"]\n"),
                (
                    "crates/atomos-vault/Cargo.toml",
                    "[package]\nname = \"atomos-vault\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the policy alone binds OpenSSL, and every other crate asks the policy",
            files: &[
                WORKSPACE,
                THE_POLICY,
                THE_BINDING,
                (
                    "crates/atomos-vault/Cargo.toml",
                    "[package]\nname = \"atomos-vault\"\n\n[dependencies]\natomos-cryptography = { workspace = true }\n",
                ),
                (
                    FUZZ,
                    "[package]\nname = \"atomos-fuzz\"\n\n[dependencies]\natomos-cryptography = { path = \"../crates/atomos-cryptography\" }\n",
                ),
            ],
            links: &[],
        },
    ],
};

/// The C-CRYPTO-2 rule.
pub(crate) const AUDIT: Rule = Rule {
    id: AUDITED,
    paragraph: AUDITED,
    holds: "atomos-testd alone enables atomos-cryptography's feature audit and names its tls::audit, the TLS checker's handshake that offers what the policy refuses (decisions 0074 and 0261)",
    // The absence is the security property itself: a second crate that
    // could speak below the policy (decision 0279, class S).
    class: Class::Security,
    set: Set::Deps,
    // Who enables the feature and names the handshake, matched to the
    // tree: an absence across every manifest and source.
    reach: Reach::Tree,
    places: &[ROOT, "crates/", FUZZ, "fuzz/targets/"],
    check: audited,
    breakers: &[
        Case {
            name: "a crate enabling the feature in its dependency",
            files: &[
                WORKSPACE,
                (
                    "crates/atomos-vault/Cargo.toml",
                    "[package]\nname = \"atomos-vault\"\n\n[dependencies]\natomos-cryptography = { workspace = true, features = [\"audit\"] }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a crate inheriting the feature from the workspace's entry",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\natomos-cryptography = { path = \"crates/atomos-cryptography\", features = [\"audit\"] }\n",
                ),
                (
                    "crates/atomos-vault/Cargo.toml",
                    "[package]\nname = \"atomos-vault\"\n\n[dependencies]\natomos-cryptography = { workspace = true }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a crate enabling it by a feature of its own, under another key",
            files: &[
                WORKSPACE,
                (
                    "crates/atomos-vault/Cargo.toml",
                    "[package]\nname = \"atomos-vault\"\n\n[dependencies]\npolicy = { package = \"atomos-cryptography\", path = \"../atomos-cryptography\", optional = true }\n\n[features]\nchecker = [\"policy?/audit\"]\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a crate naming the module's path",
            files: &[(
                "crates/atomos-vault/src/lib.rs",
                "use atomos_cryptography::tls::audit::Met;\n",
            )],
            links: &[],
        },
        Case {
            name: "a crate naming it in a group",
            files: &[(
                "crates/atomos-vault/src/lib.rs",
                "use atomos_cryptography::tls::{Client, audit::Met};\n",
            )],
            links: &[],
        },
        Case {
            name: "a crate naming it beside self in a group",
            files: &[(
                "crates/atomos-vault/src/lib.rs",
                "use atomos_cryptography::tls::{self, audit};\n",
            )],
            links: &[],
        },
        Case {
            name: "a crate taking every item of tls in a group",
            files: &[(
                "crates/atomos-vault/src/lib.rs",
                "use atomos_cryptography::tls::{Client, *};\n",
            )],
            links: &[],
        },
        Case {
            name: "a crate taking every item of tls",
            files: &[(
                "crates/atomos-vault/src/lib.rs",
                "use atomos_cryptography::tls::*;\n",
            )],
            links: &[],
        },
        Case {
            name: "a crate naming tls under another name",
            files: &[(
                "crates/atomos-vault/tests/checker.rs",
                "use atomos_cryptography::tls as t;\nfn f() { let _ = t::audit::handshake; }\n",
            )],
            links: &[],
        },
        Case {
            name: "a crate naming tls itself under another name in a group",
            files: &[(
                "crates/atomos-vault/src/lib.rs",
                "use atomos_cryptography::tls::{self as t};\n",
            )],
            links: &[],
        },
        Case {
            name: "a crate naming it in a macro's body",
            files: &[(
                "crates/atomos-vault/src/lib.rs",
                "fn f() { assert!(atomos_cryptography::tls::audit::handshake().is_ok()); }\n",
            )],
            links: &[],
        },
        Case {
            name: "a fuzz target naming it",
            files: &[(
                "fuzz/targets/check_tls.rs",
                "fn main() { let _ = atomos_cryptography::tls::audit::handshake; }\n",
            )],
            links: &[],
        },
        Case {
            name: "a crate naming it by raw identifiers",
            files: &[(
                "crates/atomos-vault/src/lib.rs",
                "use atomos_cryptography::r#tls::r#audit::Met;\n",
            )],
            links: &[],
        },
        Case {
            name: "a crate naming it in a group within a group",
            files: &[(
                "crates/atomos-vault/src/lib.rs",
                "use atomos_cryptography::tls::{Client, {audit::Met}};\n",
            )],
            links: &[],
        },
        Case {
            name: "a crate naming it after a group within the group",
            files: &[(
                "crates/atomos-vault/src/lib.rs",
                "use atomos_cryptography::tls::{client::{Client, Server}, audit};\n",
            )],
            links: &[],
        },
        Case {
            name: "a macro naming it by its metavariable",
            files: &[(
                "crates/atomos-vault/src/lib.rs",
                "macro_rules! checker {\n    ($name:ident) => {\n        atomos_cryptography::tls::$name::handshake\n    };\n}\nfn f() { let _ = checker!(audit); }\n",
            )],
            links: &[],
        },
        Case {
            name: "the policy turning it on by default",
            files: &[(
                "crates/atomos-cryptography/Cargo.toml",
                "[package]\nname = \"atomos-cryptography\"\n\n[features]\ndefault = [\"audit\"]\naudit = []\n",
            )],
            links: &[],
        },
        Case {
            name: "the policy turning it on by another feature of its own",
            files: &[(
                "crates/atomos-cryptography/Cargo.toml",
                "[package]\nname = \"atomos-cryptography\"\n\n[features]\nchecks = [\"audit\", \"other\"]\naudit = []\nother = []\n",
            )],
            links: &[],
        },
        Case {
            name: "a Rust file no lexer reads",
            files: &[("crates/atomos-vault/src/lib.rs", "fn tls() { \"open }\n")],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "the test daemon alone enables and names the handshake",
        files: &[
            WORKSPACE,
            THE_POLICY,
            THE_AUDITOR,
            THE_AUDITOR_S_CODE,
            (
                "crates/atomos-cryptography/src/tls/mod.rs",
                "#[cfg(feature = \"audit\")]\npub mod audit;\nfn f() { let _ = crate::tls::audit::handshake; }\n",
            ),
            (
                "crates/atomos-vault/Cargo.toml",
                "[package]\nname = \"atomos-vault\"\n\n[dependencies]\natomos-cryptography = { workspace = true }\n\n[features]\naudit = []\nchecks = [\"other/audit\"]\n",
            ),
            (
                "crates/atomos-vault/src/other.rs",
                "use atomos_cryptography::tls::{Client, Server};\nuse atomos_cryptography::tls::{client::{Client, Server}, Server};\nfn f() { let tls = 1; let audit = tls::Client::machine(); }\n",
            ),
            (
                "crates/atomos-vault/src/lib.rs",
                "//! Not tls::audit: a comment.\nuse atomos_cryptography::tls::{self, Client};\nfn f(audit: bool) -> &'static str { let _ = tls::GROUPS; if audit { \"tls::audit\" } else { \"\" } }\n",
            ),
        ],
        links: &[],
    }],
};

/// The C-CRYPTO-3 rule.
pub(crate) const PROBE: Rule = Rule {
    id: PROBED,
    paragraph: PROBED,
    holds: "atomos-cryptography's feature probe, a test's key of an algorithm it names, is turned on by a dev-dependency alone (roadmap M4.62)",
    // The absence is the security property itself: a program that could
    // name a probe could make a key the register does not hold (decision
    // 0279, class S).
    class: Class::Security,
    set: Set::Deps,
    // Who turns the feature on, matched to the tree: an absence across
    // every manifest.
    reach: Reach::Tree,
    places: &[ROOT, "crates/", FUZZ],
    check: probed,
    breakers: &[
        Case {
            name: "a crate turning it on in its dependency",
            files: &[
                WORKSPACE,
                (
                    "crates/atomos-vault/Cargo.toml",
                    "[package]\nname = \"atomos-vault\"\n\n[dependencies]\natomos-cryptography = { workspace = true, features = [\"probe\"] }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a crate's build script turning it on",
            files: &[
                WORKSPACE,
                (
                    "crates/atomos-vault/Cargo.toml",
                    "[package]\nname = \"atomos-vault\"\n\n[target.'cfg(unix)'.build-dependencies]\natomos-cryptography = { workspace = true, features = [\"probe\"] }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a crate inheriting it from the workspace's entry",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/*\"]\n\n[workspace.dependencies]\natomos-cryptography = { path = \"crates/atomos-cryptography\", features = [\"probe\"] }\n",
                ),
                (
                    "crates/atomos-vault/Cargo.toml",
                    "[package]\nname = \"atomos-vault\"\n\n[dependencies]\natomos-cryptography = { workspace = true }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a crate turning it on by a feature of its own, under another key",
            files: &[
                WORKSPACE,
                (
                    "crates/atomos-vault/Cargo.toml",
                    "[package]\nname = \"atomos-vault\"\n\n[dependencies]\npolicy = { package = \"atomos-cryptography\", path = \"../atomos-cryptography\", optional = true }\n\n[features]\ntesting = [\"policy?/probe\"]\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the policy turning it on by default",
            files: &[(
                "crates/atomos-cryptography/Cargo.toml",
                "[package]\nname = \"atomos-cryptography\"\n\n[features]\ndefault = [\"probe\"]\nprobe = []\n",
            )],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "a crate's tests alone turning it on",
        files: &[
            WORKSPACE,
            (
                "crates/atomos-cryptography/Cargo.toml",
                "[package]\nname = \"atomos-cryptography\"\n\n[features]\nprobe = []\n",
            ),
            (
                "crates/atomos-vault/Cargo.toml",
                "[package]\nname = \"atomos-vault\"\n\n[dependencies]\natomos-cryptography = { workspace = true }\n\n[dev-dependencies]\natomos-cryptography = { features = [\"probe\"], workspace = true }\n\n[target.'cfg(unix)'.dev-dependencies]\npolicy = { package = \"atomos-cryptography\", path = \"../atomos-cryptography\", features = [\"probe\"] }\n",
            ),
        ],
        links: &[],
    }],
};

#[cfg(test)]
mod tests {
    use atomos_testkit::workspace::crate_directories;

    use crate::Tree;

    /// Verifies: C-CRYPTO-1 never passes emptily on atomos's own workspace.
    /// Technique: a test of the repository itself. Oracle: decision 0261 --
    /// the workspace holds the binding, and its dependents are the policy.
    #[test]
    fn atomos_s_own_workspace_holds_the_binding_and_the_rule_judges_it() {
        // The manifests it reads, each named beneath the repository: the
        // workspace's, the fuzz workspace's and every crate's.
        let mut tree = Tree::new();
        for (path, file) in [
            (
                super::ROOT,
                concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml"),
            ),
            (
                super::FUZZ,
                concat!(env!("CARGO_MANIFEST_DIR"), "/../../fuzz/Cargo.toml"),
            ),
        ] {
            tree.insert(path.to_owned(), std::fs::read(file).expect("a manifest"));
        }
        let crates = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates"));
        for directory in crate_directories(crates).expect("the crates listed") {
            let within = directory.strip_prefix(crates).expect("under the crates");
            tree.insert(
                format!("crates/{}/Cargo.toml", within.to_string_lossy()),
                std::fs::read(directory.join("Cargo.toml")).expect("a manifest"),
            );
        }
        assert!(tree.under(&["crates/"]).count() > 100, "the crates found");
        let mut found = Vec::new();
        let read = super::read_manifests(&tree, super::BOUNDARY, &mut found);
        assert!(found.is_empty(), "{found:?}");
        assert!(read.iter().any(|manifest| manifest.name == super::BINDING));
        let dependents: Vec<&str> = read
            .iter()
            .filter(|manifest| {
                manifest
                    .declared
                    .iter()
                    .any(|entry| entry.package == super::BINDING)
            })
            .map(|manifest| manifest.name.as_str())
            .collect();
        assert_eq!(dependents, super::BINDERS);
        let judged = super::bound(&tree);
        assert!(judged.is_empty(), "{judged:?}");
    }
}
