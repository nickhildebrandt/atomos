// SPDX-License-Identifier: Apache-2.0

//! §3's clause on the one client of systemd's manager: the system's manager
//! is addressed by its well-known name in the files that hold the system
//! bus alone.
//!
//! Every call of `atomos_systemd_client` is addressed by a
//! `manager::Instance`: `Instance::System`, the well-known name
//! `org.freedesktop.systemd1`, which the system bus's policy gives root
//! alone; or `Instance::User`, the person's manager as the anchoring names
//! it by its unique name (decision 0216, amended 2026-12-30). On a
//! person's session bus any program of hers may take the well-known name
//! (attack-r19-1), so a call there addressed `Instance::System` asks
//! whoever took it. The compiler cannot tell the two buses apart; this
//! rule holds the place instead.
//!
//! [`RULE`], a positive set over the crates' code outside their tests: the
//! files that name `Instance::System` -- a path to it, a pattern of it, an
//! import of it, of every variant (`Instance::*`), the enum imported under
//! another name, in a macro's tokens too -- are among [`SYSTEM_BUS`], each a
//! file that asks the system's manager on the system bus or on its private
//! socket, or that reads its answers alone. The list only forbids: a file
//! named on it may leave it, and is no grant of a call it does not make. A
//! file the rule cannot read is a finding (fail closed). Documentation
//! comments are comments, and a test may address a fake manager as it
//! likes.

use syn::ext::IdentExt as _;
use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};

use crate::syntax::{self, is_production, is_rust, is_test};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of the rule (decision 0279), of §3.
const ID: &str = "C-MANAGER-1";

/// The crates the rule reads, every one, and the fuzz targets.
const PLACES: &[&str] = &["crates/", "fuzz/"];

/// The files that address the system's manager, each with where it asks
/// it: the system bus, the manager's own private socket, or nowhere.
pub(crate) const SYSTEM_BUS: &[(&str, &str)] = &[
    (
        "crates/atomos-bus/src/launcher/activation.rs",
        "the system bus's launcher, which asks the system's manager to start a bus-activated unit",
    ),
    (
        "crates/atomos-init/src/entered.rs",
        "init's entry into the system, on the system bus",
    ),
    (
        "crates/atomos-keyring/src/watch.rs",
        "the keyring's watch, a system service, on the system bus",
    ),
    (
        "crates/atomos-login/src/session.rs",
        "the login's start of a session's unit, on the system bus",
    ),
    (
        "crates/atomos-login/src/store_key.rs",
        "the login's start of a person's store, on the system bus",
    ),
    (
        "crates/atomos-power/src/poweroff.rs",
        "the power service's power-off, on the system manager's private socket, root's",
    ),
    (
        "crates/atomos-settingsd/src/program.rs",
        "the settings daemon's question of the machine's virtualisation, on the system bus",
    ),
    (
        "crates/atomos-systemd-client/src/anchor.rs",
        "the anchoring's two questions of the system's manager, on the system bus",
    ),
    (
        "crates/atomos-testd/src/fresh_run.rs",
        "the test daemon's wait for a unit's fresh run, on the system bus",
    ),
    (
        "crates/atomos-testd/src/service_manager.rs",
        "the test daemon's questions of the system's manager, on the system bus",
    ),
    (
        "crates/atomos-testd/src/started.rs",
        "the test daemon's wait for a unit started once, on the system bus",
    ),
    (
        "crates/atomos-testd/src/units.rs",
        "the test daemon's reading of a unit's run, on the system manager's private socket",
    ),
    (
        "fuzz/targets/read_systemd_answers.rs",
        "the readings of the manager's answers, which ask no bus",
    ),
];

/// The client's file, which defines the enum.
const THE_CLIENT: &str = "crates/atomos-systemd-client/src/manager.rs";

/// The rule's own source, whose cases write what it finds.
const ITSELF: &str = "crates/atomos-conformance/src/system_manager.rs";

/// The enum.
const ENUM: &str = "Instance";

/// Its variant of the system's manager.
const VARIANT: &str = "System";

/// A place in a file: its line and column.
type Place = (usize, usize);

/// The reader of a Rust file: where its code outside the tests names the
/// variant.
#[derive(Default)]
struct Reader {
    /// Where it names it.
    places: Vec<Place>,
}

impl Reader {
    /// What an import of the enum's `tree` brings: the variant, every
    /// variant, or a group of them.
    fn imported(&mut self, tree: &syn::UseTree) {
        match tree {
            syn::UseTree::Name(name) if name.ident.unraw() == VARIANT => {
                self.places.push(syntax::place(name.ident.span()));
            }
            syn::UseTree::Rename(renamed) if renamed.ident.unraw() == VARIANT => {
                self.places.push(syntax::place(renamed.ident.span()));
            }
            syn::UseTree::Glob(glob) => self.places.push(syntax::place(glob.span())),
            syn::UseTree::Group(group) => {
                for item in &group.items {
                    self.imported(item);
                }
            }
            _ => {}
        }
    }

    /// Every `Instance::System` in a macro's tokens: the enum's word, two
    /// colons, and the variant's word, in one group.
    fn tokens(&mut self, stream: proc_macro2::TokenStream) {
        // How far the tokens read so far go towards the path: nothing, the
        // enum, one colon after it, two.
        let mut towards = 0_u8;
        for token in stream {
            match token {
                proc_macro2::TokenTree::Ident(word) => {
                    let read = word.unraw();
                    if towards == 3 && read == VARIANT {
                        self.places.push(syntax::place(word.span()));
                    }
                    towards = u8::from(read == ENUM);
                }
                proc_macro2::TokenTree::Punct(punct)
                    if punct.as_char() == ':' && (towards == 1 || towards == 2) =>
                {
                    towards += 1;
                }
                proc_macro2::TokenTree::Group(group) => {
                    self.tokens(group.stream());
                    towards = 0;
                }
                _ => towards = 0,
            }
        }
    }
}

impl<'ast> Visit<'ast> for Reader {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        let segments: Vec<&syn::PathSegment> = path.segments.iter().collect();
        for pair in segments.windows(2) {
            if let [enumeration, variant] = pair
                && enumeration.ident.unraw() == ENUM
                && variant.ident.unraw() == VARIANT
            {
                self.places.push(syntax::place(variant.ident.span()));
            }
        }
        visit::visit_path(self, path);
    }

    fn visit_use_path(&mut self, path: &'ast syn::UsePath) {
        if path.ident.unraw() == ENUM {
            self.imported(&path.tree);
        }
        visit::visit_use_path(self, path);
    }

    fn visit_use_rename(&mut self, renamed: &'ast syn::UseRename) {
        if renamed.ident.unraw() == ENUM {
            self.places.push(syntax::place(renamed.rename.span()));
        }
        visit::visit_use_rename(self, renamed);
    }

    fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
        if !attribute.path().is_ident("doc") {
            visit::visit_attribute(self, attribute);
        }
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        self.tokens(invoked.tokens.clone());
        visit::visit_macro(self, invoked);
    }

    fn visit_item(&mut self, item: &'ast syn::Item) {
        let attributes: &[syn::Attribute] = match item {
            syn::Item::Fn(function) => &function.attrs,
            syn::Item::Impl(block) => &block.attrs,
            syn::Item::Mod(module) => &module.attrs,
            _ => &[],
        };
        if !is_test(attributes) {
            visit::visit_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if !is_test(&function.attrs) {
            visit::visit_impl_item_fn(self, function);
        }
    }
}

/// Every place of a file of the crates' code, or of a fuzz target, off
/// [`SYSTEM_BUS`] that names the system's manager's variant.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        let code = is_production(path) || (path.starts_with("fuzz/") && is_rust(path));
        let listed = SYSTEM_BUS.iter().any(|(file, _)| *file == path);
        if path == ITSELF || path == THE_CLIENT || listed || !code {
            continue;
        }
        let file = match syntax::read(path, bytes, ID) {
            Err(unread) => {
                findings.push(unread);
                continue;
            }
            Ok(file) => file,
        };
        let mut reader = Reader::default();
        reader.visit_file(&file);
        findings.extend(reader.places.into_iter().map(|(line, column)| Finding {
            path: path.to_owned(),
            line,
            column,
            rule: ID,
            message: format!(
                "addresses the system's manager by its well-known name, which on a person's \
                 session bus any program of hers may hold; the person's manager is \
                 {ENUM}::User as the anchoring names it, and {ENUM}::{VARIANT} is for the files \
                 that hold the system bus, the list of {ITSELF}"
            ),
        }));
    }
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "the system's manager is addressed by its well-known name, Instance::System, only in \
            the files that hold the system bus, listed",
    verifies: &[],
    // A positive set (decision 0279): the files that name the variant are
    // among those the list names, which hold the system bus.
    class: Class::Positive,
    set: Set::Lint,
    // What a file is found for is the file alone.
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "the compositor's start addressed to the system's manager on the session bus",
            files: &[(
                "crates/atomos-compositor/src/starting.rs",
                "fn f() { manager::start_unit(manager::Instance::System, \"a.target\", m); }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-compositor/src/starting.rs",
                line: 1,
                says: "addresses the system's manager by its well-known name, which on a person's session bus any program of hers may hold; the person's manager is Instance::User as",
            }]),
        },
        Breaker {
            name: "the variant imported, every variant imported, the enum renamed",
            files: &[(
                "crates/atomos-console/src/host.rs",
                "use atomos_systemd_client::manager::Instance::System;\n\
                 use atomos_systemd_client::manager::Instance::*;\n\
                 use atomos_systemd_client::manager::{Instance as Manager, Job};\n\
                 use atomos_systemd_client::manager::Instance::{User, System as S};\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-console/src/host.rs",
                    line: 1,
                    says: "addresses the system's manager by its well-known name, which on a person's session bus any program of hers may hold; the person's manager is Instance::User as",
                },
                Expected {
                    path: "crates/atomos-console/src/host.rs",
                    line: 2,
                    says: "addresses the system's manager by its well-known name, which on a person's session bus any program of hers may hold; the person's manager is Instance::User as",
                },
                Expected {
                    path: "crates/atomos-console/src/host.rs",
                    line: 3,
                    says: "addresses the system's manager by its well-known name, which on a person's session bus any program of hers may hold; the person's manager is Instance::User as",
                },
                Expected {
                    path: "crates/atomos-console/src/host.rs",
                    line: 4,
                    says: "addresses the system's manager by its well-known name, which on a person's session bus any program of hers may hold; the person's manager is Instance::User as",
                },
            ]),
        },
        Breaker {
            name: "the variant in a macro's tokens and in a pattern",
            files: &[(
                "crates/atomos-console-host/src/manager.rs",
                "fn f(to: Instance) {\n    glib::clone!(move || manager::subscribe(Instance::System));\n    \
                 if let Instance::System = to {}\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-console-host/src/manager.rs",
                    line: 2,
                    says: "addresses the system's manager by its well-known name, which on a person's session bus any program of hers may hold; the person's manager is Instance::User as",
                },
                Expected {
                    path: "crates/atomos-console-host/src/manager.rs",
                    line: 3,
                    says: "addresses the system's manager by its well-known name, which on a person's session bus any program of hers may hold; the person's manager is Instance::User as",
                },
            ]),
        },
        Breaker {
            name: "a file that does not parse",
            files: &[("crates/atomos-alpha/src/lib.rs", "fn f( {")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read (line 1, column 7: cannot parse string into token stream; the compiler refuses it too)",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the listed files, the client, the person's manager, and the variant in comments and \
               tests",
        files: &[
            (
                "crates/atomos-login/src/session.rs",
                "fn f() { manager::start_unit(Instance::System, \"a.service\", m); }",
            ),
            (
                THE_CLIENT,
                "pub enum Instance<'a> { System, User(&'a UserInstance) }\n\
                 impl Instance<'_> { fn n(&self) { match self { Self::System => {}, Self::User(_) => {} } } }\n",
            ),
            (
                "crates/atomos-alpha/src/lib.rs",
                "//! Addressed as `Instance::System` on the system bus.\n\
                 /// Not `Instance::System`.\n\
                 pub fn f(m: &UserInstance) { manager::subscribe(Instance::User(m)); }\n\
                 fn g() { let _ = (System, Instance, other::System); }\n\
                 fn h() { m!(Instance, ::System); m!(Instance: System); }\n\
                 #[cfg(test)]\nmod tests { fn g() { manager::subscribe(Instance::System); } }\n\
                 #[test]\nfn h() { let _ = Instance::System; }\n\
                 struct A;\n\
                 #[cfg(test)]\nimpl A { fn i() { let _ = Instance::System; } }\n\
                 impl A { #[cfg(test)] fn j() { let _ = Instance::System; } fn k() {} }\n",
            ),
            (
                "crates/atomos-alpha/tests/fake.rs",
                "fn f() { manager::start_unit(Instance::System, \"a\", m); }",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::{RULE, SYSTEM_BUS};

    /// The places the rule finds in `files`, each `path:line:column`.
    fn found(files: &[(&str, &str)]) -> Vec<String> {
        let mut tree = crate::Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        (RULE.check)(&tree)
            .into_iter()
            .map(|finding| format!("{}:{}:{}", finding.path, finding.line, finding.column))
            .collect()
    }

    /// Verifies: REQ-PERM-98. Technique: partition. Oracle: specification
    /// -- decision 0216, amended 2026-12-30: each way a file names the
    /// variant -- a path, an import of it, of every variant, under another
    /// name, the enum renamed, a macro's tokens, a pattern -- is found at
    /// its own place.
    #[test]
    fn each_way_of_naming_the_system_s_manager_off_the_list_is_found_at_its_place() {
        assert_eq!(
            found(RULE.breakers.all()[1].files),
            [
                "crates/atomos-console/src/host.rs:1:47",
                "crates/atomos-console/src/host.rs:2:47",
                "crates/atomos-console/src/host.rs:3:50",
                "crates/atomos-console/src/host.rs:4:54",
            ]
        );
        assert_eq!(
            found(RULE.breakers.all()[2].files),
            [
                "crates/atomos-console-host/src/manager.rs:2:55",
                "crates/atomos-console-host/src/manager.rs:3:22",
            ]
        );
    }

    /// Verifies: REQ-PERM-98. Technique: example. Oracle: specification --
    /// the finding says where, what the file did and where the list is.
    #[test]
    fn what_it_finds_says_where_and_why() {
        let found = (RULE.check)(&RULE.breakers.all()[0].tree());
        assert_eq!(
            found.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "crates/atomos-compositor/src/starting.rs:1:49: addresses the system's manager \
                 by its well-known name, which on a person's session bus any program of hers \
                 may hold; the person's manager is Instance::User as the anchoring names it, \
                 and Instance::System is for the files that hold the system bus, the list of \
                 crates/atomos-conformance/src/system_manager.rs (C-MANAGER-1)"
            ]
        );
    }

    /// Verifies: REQ-PERM-98. Technique: example. Oracle: specification --
    /// every file the list names is a Rust file of the crates or a fuzz
    /// target, named once, with why.
    #[test]
    fn the_list_names_each_file_once_with_why() {
        let mut paths: Vec<&str> = SYSTEM_BUS.iter().map(|(path, _)| *path).collect();
        assert!(SYSTEM_BUS.iter().all(|(path, why)| {
            std::path::Path::new(path).extension() == Some(std::ffi::OsStr::new("rs"))
                && !why.is_empty()
        }));
        paths.sort_unstable();
        paths.dedup();
        assert_eq!(paths.len(), SYSTEM_BUS.len());
    }
}
