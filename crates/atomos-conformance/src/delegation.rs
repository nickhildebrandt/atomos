// SPDX-License-Identifier: Apache-2.0

//! §5d.53, the compositor's one delegation: every interface it serves is
//! handed to its handlers through `atomos-wayland`'s delegation, which
//! accounts each request, destruction and bind.
//!
//! A dispatch is charged its client's requests alone, and the clean-up the
//! backend runs after them -- the objects of clients gone, and of others
//! the compositor was done with -- is no client's (roadmap M22.442, block
//! panelbudget). What tells the two apart is the account kept by
//! `atomos_wayland::delegate_dispatch!` and `delegate_global_dispatch!`,
//! which implement `wayland_server::Dispatch` and `GlobalDispatch` for the
//! compositor's state and wrap each handler. Clippy refuses
//! `wayland-server`'s own delegation macros (`ci/owners.tsv`); this rule
//! holds the rest: an `impl` of either trait written by hand for the state
//! would hand its interface to its handlers without the account, and its
//! clean-up would be charged to the client dispatched again.
//!
//! [`RULE`]: in the code of every crate outside its tests, an `impl` of
//! `wayland_server`'s `Dispatch` or `GlobalDispatch` -- named by its path
//! from `wayland_server`, or by a name the file imports from it, renamed or
//! not -- is a handler's: its third parameter, the state it serves, is one
//! of the `impl`'s own type parameters (`impl<D> Dispatch<WlShmPool,
//! PoolData, D> for ShmState`). One that names the state -- two
//! parameters, the third the state itself, or a state named -- is a
//! finding. `wayland_client`'s traits of the same names, a client's, are
//! no concern of it. The delegation's own `impl`s are written in its
//! macros' tokens, which are no item the rule reads.
//!
//! A file the rule cannot read is a finding (fail closed). What it cannot
//! see, said: a trait reached through an alias or a re-export of another
//! crate, which review holds.

use std::collections::BTreeSet;

use syn::visit::{self, Visit};

use crate::syntax::{self, is_production, is_test};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-DISPATCH-1";

/// The crates the rule reads: every one.
const PLACES: &[&str] = &["crates/"];

/// The traits whose `impl`s for the state hand an interface to its
/// handlers.
const TRAITS: &[&str] = &["Dispatch", "GlobalDispatch"];

/// The crate the traits are of.
const SERVER: &str = "wayland_server";

/// What a finding says.
const INSTEAD: &str = "hands its interface to its handlers without the account; implement it for a \
                       handler, generic over the state, and delegate it with \
                       atomos_wayland::delegate_dispatch! or delegate_global_dispatch! (§5d.53)";

/// A place in a file, and what is wrong there.
type Place = (usize, usize, String);

/// The names a file gives the traits by importing them from
/// `wayland_server`: each as it is used, renamed or not.
#[derive(Default)]
struct Imported {
    names: BTreeSet<String>,
}

impl Imported {
    /// Every name `tree`, below the path `within`, imports of the traits.
    fn tree(&mut self, tree: &syn::UseTree, within: &[String]) {
        match tree {
            syn::UseTree::Path(path) => {
                let mut within = within.to_vec();
                within.push(path.ident.to_string());
                self.tree(&path.tree, &within);
            }
            syn::UseTree::Name(name) => {
                let trait_name = name.ident.to_string();
                if Self::is_server(within) && TRAITS.contains(&trait_name.as_str()) {
                    self.names.insert(trait_name);
                }
            }
            syn::UseTree::Rename(rename) => {
                if Self::is_server(within) && TRAITS.contains(&rename.ident.to_string().as_str()) {
                    self.names.insert(rename.rename.to_string());
                }
            }
            syn::UseTree::Glob(_) => {
                if Self::is_server(within) {
                    self.names
                        .extend(TRAITS.iter().map(|name| (*name).to_owned()));
                }
            }
            syn::UseTree::Group(group) => {
                for tree in &group.items {
                    self.tree(tree, within);
                }
            }
        }
    }

    /// Whether `within` is `wayland_server`'s root.
    fn is_server(within: &[String]) -> bool {
        matches!(within, [only] if only == SERVER)
    }
}

impl<'ast> Visit<'ast> for Imported {
    fn visit_item_use(&mut self, used: &'ast syn::ItemUse) {
        self.tree(&used.tree, &[]);
    }
}

/// The reader of a Rust file: every `impl` of the traits outside the tests
/// that names the state.
struct Reader {
    imported: BTreeSet<String>,
    places: Vec<Place>,
}

impl Reader {
    /// Whether `path` names one of the traits: by its path from
    /// `wayland_server`, or as the file imported it.
    fn names_a_trait(&self, path: &syn::Path) -> bool {
        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        match segments.as_slice() {
            [only] => self.imported.contains(only),
            [server, name] => server == SERVER && TRAITS.contains(&name.as_str()),
            _ => false,
        }
    }
}

/// Whether `arguments`, a trait's, name as its third the state as one of
/// `parameters`, the `impl`'s own type parameters.
fn is_a_handler_s(arguments: &syn::PathArguments, parameters: &BTreeSet<String>) -> bool {
    let syn::PathArguments::AngleBracketed(arguments) = arguments else {
        return false;
    };
    let types: Vec<&syn::Type> = arguments
        .args
        .iter()
        .filter_map(|argument| match argument {
            syn::GenericArgument::Type(argument) => Some(argument),
            _ => None,
        })
        .collect();
    let [_, _, syn::Type::Path(state)] = types.as_slice() else {
        return false;
    };
    state.qself.is_none()
        && state
            .path
            .get_ident()
            .is_some_and(|ident| parameters.contains(&ident.to_string()))
}

impl<'ast> Visit<'ast> for Reader {
    fn visit_item_impl(&mut self, block: &'ast syn::ItemImpl) {
        if is_test(&block.attrs) {
            return;
        }
        if let Some((path, _)) = &block.trait_
            && self.names_a_trait(path)
        {
            let parameters: BTreeSet<String> = block
                .generics
                .type_params()
                .map(|parameter| parameter.ident.to_string())
                .collect();
            let arguments = path
                .segments
                .last()
                .map_or(&syn::PathArguments::None, |segment| &segment.arguments);
            if !is_a_handler_s(arguments, &parameters) {
                let (line, column) = syntax::place(block.impl_token.span);
                self.places.push((
                    line,
                    column,
                    format!("implements {SERVER}'s trait for the state: {INSTEAD}"),
                ));
            }
        }
        visit::visit_item_impl(self, block);
    }

    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if !is_test(&module.attrs) {
            visit::visit_item_mod(self, module);
        }
    }

    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        if !is_test(&function.attrs) {
            visit::visit_item_fn(self, function);
        }
    }
}

/// Every `impl` in the crates' code outside the tests that hands an
/// interface to its handlers without the account.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        if !is_production(path) {
            continue;
        }
        match syntax::read(path, bytes, ID) {
            Err(unread) => findings.push(unread),
            Ok(file) => {
                let mut imported = Imported::default();
                imported.visit_file(&file);
                let mut reader = Reader {
                    imported: imported.names,
                    places: Vec::new(),
                };
                reader.visit_file(&file);
                findings.extend(
                    reader
                        .places
                        .into_iter()
                        .map(|(line, column, message)| Finding {
                            path: path.to_owned(),
                            line,
                            column,
                            rule: ID,
                            message,
                        }),
                );
            }
        }
    }
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "the compositor hands every interface to its handlers through the delegation that \
            accounts it",
    verifies: &[],
    // A construction (decision 0279): the account is the delegation's,
    // and no code bypasses it.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "the state's own Dispatch, named from wayland_server",
            files: &[(
                "crates/atomos-compositor/src/desktop/mod.rs",
                "impl wayland_server::Dispatch<WlSurface, ()> for Desktop {}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-compositor/src/desktop/mod.rs",
                line: 1,
                says: "implements wayland_server's trait for the state",
            }]),
        },
        Breaker {
            name: "the state's own GlobalDispatch, imported in a group",
            files: &[(
                "crates/atomos-wayland/src/output.rs",
                "use wayland_server::{Client, GlobalDispatch};\n\
                 impl GlobalDispatch<WlOutput, ()> for State {}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-wayland/src/output.rs",
                line: 2,
                says: "implements wayland_server's trait for the state",
            }]),
        },
        Breaker {
            name: "the state named as the third parameter, the trait renamed",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "use wayland_server::Dispatch as Handed;\n\
                 impl Handed<WlRegion, (), State> for State {}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 2,
                says: "implements wayland_server's trait for the state",
            }]),
        },
        Breaker {
            name: "a generic impl for a handler whose third parameter is no parameter of it",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "use wayland_server::*;\nimpl<D> Dispatch<WlRegion, (), Desktop> for Handler {}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 2,
                says: "implements wayland_server's trait for the state",
            }]),
        },
        Breaker {
            name: "the state's own Dispatch named without its parameters",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "impl wayland_server::Dispatch for State {}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "implements wayland_server's trait for the state",
            }]),
        },
        Breaker {
            name: "a lifetime among the parameters, the state the third of them",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "impl<'a, D> wayland_server::Dispatch<'a, A, B, State> for State {}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "implements wayland_server's trait for the state",
            }]),
        },
        Breaker {
            name: "an impl inside a module",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "mod inner { impl wayland_server::Dispatch<A, B> for S {} }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 1,
                says: "implements wayland_server's trait for the state",
            }]),
        },
        Breaker {
            name: "a file that does not parse",
            files: &[("crates/atomos-alpha/src/lib.rs", "impl {")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read (line 1, column 6",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "handlers generic over the state, a client's traits, and the tests",
        files: &[
            (
                "crates/atomos-wayland/src/shm.rs",
                "use wayland_server::{Dispatch, GlobalDispatch};\n\
                     impl<D> Dispatch<WlShmPool, PoolData, D> for ShmState where D: Dispatch<WlShmPool, PoolData> {}\n\
                     impl<D> GlobalDispatch<WlShm, (), D> for ShmState {}\n\
                     impl<I, U, D> wayland_server::Dispatch<I, U, D> for Inert {}\n\
                     impl<Data, S> atomos_event_loop::source::Dispatch<Data> for S {}\n\
                     #[cfg(test)]\nmod tests { impl wayland_server::Dispatch<A, B> for S {} }\n\
                     #[cfg(test)]\nimpl wayland_server::Dispatch<A, B> for T {}\n\
                     #[test]\nfn f() { impl wayland_server::Dispatch<A, B> for U {} }\n",
            ),
            (
                "crates/atomos-shell/src/connection.rs",
                "use wayland_client::{Dispatch, protocol::wl_registry::WlRegistry};\n\
                     impl Dispatch<WlRegistry, ()> for Heard {}",
            ),
            (
                "crates/atomos-wayland/src/clients/account.rs",
                "macro_rules! delegate_dispatch { ($s:ty) => { impl wayland_server::Dispatch<A, B> for $s {} }; }",
            ),
            (
                "crates/atomos-wayland/tests/clients.rs",
                "impl wayland_server::Dispatch<WlRegion, (), Hostile> for Handlers {}",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::Tree;

    #[test]
    fn a_finding_names_the_place_of_the_impl_and_the_way_instead() {
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-alpha/src/lib.rs",
            b"\n\nimpl wayland_server::GlobalDispatch<A, B> for State {}\n".to_vec(),
        );
        let found = (RULE.check)(&tree);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].line, found[0].column), (3, 1));
        assert!(
            found[0]
                .message
                .contains("atomos_wayland::delegate_dispatch!"),
            "{}",
            found[0].message
        );
    }
}
