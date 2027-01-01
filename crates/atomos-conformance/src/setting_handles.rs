// SPDX-License-Identifier: Apache-2.0

//! Decision 0410 point 1, what a level forbids does not compile: a handle
//! of a setting, `Setting::new` or `Preference::new` of
//! atomos-preferences-model, is made only where the compiler evaluates it.
//!
//! Both are `const fn`s that refuse an unsound definition -- a level the
//! handle may not have, a type that is not the setting's -- by a panic.
//! Made in a `const` or `static` item, an associated constant or a `const`
//! block, that panic stops the build; made anywhere else, it stops the
//! program at run time, which REQ-PREFERENCES-2 refuses. The rule finds
//! every path that names either outside such an item -- a call, or the
//! function handed on as a value -- in every Rust file of the crates and
//! the fuzz targets but the model's own crate, which defines the two and
//! tests their panics, and in a macro's arguments where they are
//! expressions. A file the rule cannot read is a finding (fail closed).
//! What it cannot see, said: either type renamed by a `use ... as`, which
//! review holds.

use syn::parse::Parser as _;
use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};

use crate::syntax::{self, is_rust};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-SETTINGS-1";

/// The places the rule reads: the crates and the fuzz targets.
const PLACES: &[&str] = &["crates/", "fuzz/targets/"];

/// The model's own crate, which defines the handles and tests their
/// panics at run time.
const MODEL: &str = "crates/atomos-preferences-model/";

/// The types whose `new` makes a handle.
const HANDLES: &[&str] = &["Setting", "Preference"];

/// What a finding says.
const FOUND: &str = "makes a setting's handle outside a constant, where an unsound definition \
                     stops the program at run time rather than the build; make it in a `const` \
                     or `static` item";

/// Whether `path` names a handle's `new`: its last two segments are one
/// of [`HANDLES`] and `new`.
fn is_handle(path: &syn::Path) -> bool {
    let mut segments = path.segments.iter().rev();
    let (Some(last), Some(before)) = (segments.next(), segments.next()) else {
        return false;
    };
    last.ident == "new" && HANDLES.iter().any(|handle| before.ident == handle)
}

/// The handles a file makes outside a constant, by their places.
struct Reader {
    /// How many constants the walk is within.
    constants: usize,
    /// The places found.
    places: Vec<(usize, usize)>,
}

impl Reader {
    /// `walk` run within one more constant.
    fn within(&mut self, walk: impl FnOnce(&mut Self)) {
        self.constants += 1;
        walk(self);
        self.constants -= 1;
    }
}

impl<'ast> Visit<'ast> for Reader {
    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        self.within(|reader| visit::visit_item_const(reader, item));
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        self.within(|reader| visit::visit_item_static(reader, item));
    }

    fn visit_impl_item_const(&mut self, item: &'ast syn::ImplItemConst) {
        self.within(|reader| visit::visit_impl_item_const(reader, item));
    }

    fn visit_trait_item_const(&mut self, item: &'ast syn::TraitItemConst) {
        self.within(|reader| visit::visit_trait_item_const(reader, item));
    }

    fn visit_expr_const(&mut self, block: &'ast syn::ExprConst) {
        self.within(|reader| visit::visit_expr_const(reader, block));
    }

    fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
        if self.constants == 0 && is_handle(&path.path) {
            self.places.push(syntax::place(path.span()));
        }
        visit::visit_expr_path(self, path);
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        // A macro's arguments, where they are expressions: an assertion's.
        let parser = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
        if let Ok(expressions) = parser.parse2(invoked.tokens.clone()) {
            for expression in &expressions {
                self.visit_expr(expression);
            }
        }
    }
}

/// Every setting's handle made outside a constant.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        if !is_rust(path) || path.starts_with(MODEL) {
            continue;
        }
        // Every handle the rule finds is named by its `new`, after a type
        // of the model's: a file without both has none.
        if !syntax::holds(bytes, b"::new")
            || !HANDLES
                .iter()
                .any(|handle| syntax::holds(bytes, handle.as_bytes()))
        {
            continue;
        }
        let file = match syntax::read(path, bytes, ID) {
            Ok(file) => file,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let mut reader = Reader {
            constants: 0,
            places: Vec::new(),
        };
        reader.visit_file(&file);
        findings.extend(reader.places.into_iter().map(|(line, column)| Finding {
            path: path.to_owned(),
            line,
            column,
            rule: ID,
            message: FOUND.to_owned(),
        }));
    }
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a setting's handle is made only in a constant, so that an unsound definition stops \
            the build",
    verifies: &[],
    // A construction (decision 0279): the handles' `const fn`s refuse an
    // unsound definition, and this holds every handle to a constant, where
    // that refusal is the compiler's.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a preference made in a function's body",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f(p: &mut Preferences) {\n    \
                 let _ = p.set(Preference::new(&DEFINITIONS[0]), true);\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 2,
                says: "makes a setting's handle outside a constant, where an unsound definition stops the program at run time rather than the build",
            }]),
        },
        Breaker {
            name: "a setting by its whole path with its type, in an assertion, and a preference's \
                   new handed on",
            files: &[(
                "crates/atomos-alpha/tests/a.rs",
                "fn f(p: &Preferences) {\n    \
                 assert!(p.get(atomos_preferences_model::Setting::<bool>::new(&D)).is_ok());\n    \
                 let _ = DEFINITIONS.iter().map(Preference::<bool>::new);\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/tests/a.rs",
                    line: 2,
                    says: "makes a setting's handle outside a constant, where an unsound definition stops the program at run time rather than the build",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/a.rs",
                    line: 3,
                    says: "makes a setting's handle outside a constant, where an unsound definition stops the program at run time rather than the build",
                },
            ]),
        },
        Breaker {
            name: "a setting made in a const fn, which runs at run time too",
            files: &[(
                "fuzz/targets/a.rs",
                "const fn dark() -> Setting<bool> { Setting::new(&DEFINITIONS[0]) }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/a.rs",
                line: 1,
                says: "makes a setting's handle outside a constant, where an unsound definition stops the program at run time rather than the build",
            }]),
        },
        Breaker {
            name: "a source that does not parse",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "fn f( { Preference::new(&D) }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "handles made in a const item, a static, an associated constant of an impl and of a \
               trait and a const block, the model's own crate, and a new of another type",
        files: &[
            (
                "crates/atomos-alpha/src/settings.rs",
                "pub const DARK: Preference<bool> = Preference::new(&DEFINITIONS[0]);\n\
                 static ZONE: Setting<String> = atomos_preferences_model::Setting::new(&D[1]);\n\
                 impl Program {\n    const ACCENT: Preference<Word> = Preference::<Word>::new(&D[2]);\n}\n\
                 trait Declares {\n    const LAYOUT: Preference<String> = Preference::new(&D[5]);\n}\n\
                 fn f(p: &Preferences) {\n    \
                 const STRICT: Setting<bool> = Setting::new(&D[3]);\n    \
                 let _ = p.get(STRICT);\n    \
                 let _ = p.get(const { Setting::<bool>::new(&D[4]) });\n    \
                 let _ = Vec::<u8>::new();\n}\n",
            ),
            (
                "crates/atomos-preferences-model/src/value.rs",
                "fn f() { let _ = Preference::<bool>::new(&FIXED); }\n",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::RULE;

    /// The places each breaker's handles are found at.
    fn found(index: usize) -> Vec<(String, usize, usize)> {
        (RULE.check)(&RULE.breakers.all()[index].tree())
            .into_iter()
            .map(|finding| (finding.path, finding.line, finding.column))
            .collect()
    }

    /// A handle made outside a constant -- called in a body, by its whole
    /// path and type in an assertion, handed on as a function, in a
    /// `const fn` -- is found at its place, and what it says names the way.
    ///
    /// Verifies: REQ-PREFERENCES-2. Technique: partition. Oracle: specification.
    #[test]
    fn each_handle_made_outside_a_constant_is_found_at_its_place() {
        let lib = "crates/atomos-alpha/src/lib.rs".to_owned();
        assert_eq!(found(0), [(lib.clone(), 2, 19)]);
        let test = "crates/atomos-alpha/tests/a.rs".to_owned();
        assert_eq!(found(1), [(test.clone(), 2, 19), (test, 3, 36)]);
        assert_eq!(found(2), [("fuzz/targets/a.rs".to_owned(), 1, 36)]);
        assert_eq!(found(3), [(lib, 0, 0)]);
        let said = (RULE.check)(&RULE.breakers.all()[0].tree())
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        assert_eq!(
            said,
            [
                "crates/atomos-alpha/src/lib.rs:2:19: makes a setting's handle outside a \
                 constant, where an unsound definition stops the program at run time rather \
                 than the build; make it in a `const` or `static` item (C-SETTINGS-1)"
            ]
        );
    }

    /// Every handle made in a constant, and every file of the model's own
    /// crate, passes.
    ///
    /// Verifies: REQ-PREFERENCES-2. Technique: partition. Oracle: specification.
    #[test]
    fn handles_made_in_constants_pass() {
        assert_eq!((RULE.check)(&RULE.passers.all()[0].tree()), []);
    }
}
