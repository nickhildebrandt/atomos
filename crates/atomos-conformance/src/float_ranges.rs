// SPDX-License-Identifier: Apache-2.0

//! §5d rule 34, a float drawn in a property test the one way: no range of
//! floats is a proptest strategy.
//!
//! proptest 1.12.0's strategy for a range of floats fails now and then
//! before the test's body runs: its sampler's debug assertion, `self.low -
//! result < initial.step` (`src/num/float_samplers.rs`, line 139), compares
//! a draw's overshoot below the lower bound, positive, with a step that is
//! negative wherever the lower bound is the lesser in magnitude, and fails
//! at every such draw (measurement 0361; proptest issue 683, its fix in no
//! release). A test of the Image Viewer's model failed so on 2026-12-23.
//! `atomos_testkit::floats::within` draws an integer and scales it onto the
//! range, reaching no float sampler of proptest's: that is the
//! construction, and this rule holds every property test to it. The rule
//! refuses every range it reads as one of floats, not only those whose
//! bounds can meet the defect: which they are depends on the bounds'
//! values, which a variable or a constant of another crate hides from the
//! rule, and one way is simpler to hold than two.
//!
//! [`RULE`]: in every Rust file of the crates and the fuzz targets -- but a
//! crate's `tests/fixtures/` and `tests/golden/`, which are data -- a range
//! expression with a float bound, either of them, where proptest takes it
//! for a strategy: after a binding's `in` in a `proptest!` or a
//! `prop_compose!`; as an argument of `prop_oneof!` or of a call of
//! proptest's -- a path from `proptest` or `prop`, from a name the file
//! imports from either, or one of the collection and option functions,
//! which a glob imports bare, but for `Just` and `LazyJust`, which hold a
//! value; as the receiver of a strategy's method (`prop_map` and every
//! `prop_` method, `boxed`, `sboxed`, `no_shrink`, `new_tree`), and as what
//! a closure handed to `prop_flat_map`, `prop_ind_flat_map`,
//! `prop_ind_flat_map2` or `prop_recursive` returns; and as what a function
//! that returns a `Strategy`, a `BoxedStrategy` or an `SBoxedStrategy`
//! returns. Inside a strategy, the reading goes through tuples, arrays,
//! parentheses, references, blocks, and the branches of an `if` and a
//! `match`. A bound is a float's where it holds a float literal (`1.0`,
//! `1e6`, `1_f64`), a path through `f32` or `f64` (`f64::MAX`,
//! `std::f64::consts::PI`), a cast to either, or a constant or static the
//! file itself declares of either type. A range anywhere else -- a `for`
//! loop's, `contains`'s, a slice's -- is no strategy, and the rule passes
//! it.
//!
//! One file is exempted, by its path: [`CHARACTERISATION`], the test that
//! draws from proptest's own sampler until its defect shows, and fails the
//! day a release of proptest holds the fix -- the signal that ends this
//! rule (the coordinator's grant, 2026-12-24).
//!
//! A file the rule cannot read is a finding (fail closed); so is a
//! binding's strategy that is no expression, and a body that is no block.
//! What it cannot see, said: a bound whose type only the compiler knows --
//! a variable, a constant of another file or crate, a function's result --
//! and a range handed to a function of the test's own that makes a strategy
//! of it, or returned by one that does not say `Strategy` in its type.
//! Review holds them.

use std::collections::BTreeSet;

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::parse::Parser as _;
use syn::visit::{self, Visit};

use crate::syntax::{self, is_punct, is_rust, within_crate};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The id of the rule (decision 0279).
const ID: &str = "C-TESTCODE-6";

/// The crates and the fuzz targets: every Rust file a property test may be
/// in.
const PLACES: &[&str] = &["crates/", "fuzz/targets/"];

/// The places within a crate that hold data, not code it compiles (§5d
/// rule 32).
const DATA: &[&str] = &["tests/fixtures/", "tests/golden/"];

/// The rule's one exemption: the test that characterises proptest's defect
/// by drawing from its own sampler, which must reach it (measurement 0361).
const CHARACTERISATION: &str = "crates/atomos-testkit/tests/proptest_float_sampler.rs";

/// proptest's functions that make a strategy of strategies, which a glob
/// import names bare: its collections' and its option's and result's.
const COMBINATORS: &[&str] = &[
    "binary_heap",
    "btree_map",
    "btree_set",
    "hash_map",
    "hash_set",
    "linked_list",
    "maybe_err",
    "maybe_ok",
    "of",
    "vec",
    "vec_deque",
    "weighted",
];

/// proptest's strategies that hold the value they are given, a range among
/// them, rather than draw from it.
const HOLDERS: &[&str] = &["Just", "LazyJust"];

/// A strategy's methods, besides every `prop_` one, whose receiver is a
/// strategy.
const METHODS: &[&str] = &["boxed", "no_shrink", "new_tree", "sboxed"];

/// A strategy's methods whose closure returns a strategy.
const FLAT_MAPS: &[&str] = &[
    "prop_flat_map",
    "prop_ind_flat_map",
    "prop_ind_flat_map2",
    "prop_recursive",
];

/// The types a function returns a strategy as.
const STRATEGIES: &[&str] = &["BoxedStrategy", "SBoxedStrategy", "Strategy"];

/// What a finding says.
const FOUND: &str = "a range of floats as a property test's strategy, which proptest 1.12.0 \
                     draws by a sampler whose debug assertion fails at random (measurement \
                     0361); draw it by atomos_testkit::floats::within(range)";

/// A place in a file, and what is wrong there.
type Place = (usize, usize, String);

/// Whether `name` is `f32` or `f64`.
fn is_float_type(name: &str) -> bool {
    name == "f32" || name == "f64"
}

/// Whether `ty` is `f32` or `f64`, written bare.
fn names_float(ty: &syn::Type) -> bool {
    matches!(ty, syn::Type::Path(path) if path.qself.is_none()
        && path.path.segments.len() == 1
        && is_float_type(&path.path.segments[0].ident.to_string()))
}

/// The file's own constants and statics of a float's type, by their names.
struct Constants {
    names: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for Constants {
    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        if names_float(&item.ty) {
            self.names.insert(item.ident.to_string());
        }
        visit::visit_item_const(self, item);
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        if names_float(&item.ty) {
            self.names.insert(item.ident.to_string());
        }
        visit::visit_item_static(self, item);
    }

    fn visit_impl_item_const(&mut self, item: &'ast syn::ImplItemConst) {
        if names_float(&item.ty) {
            self.names.insert(item.ident.to_string());
        }
        visit::visit_impl_item_const(self, item);
    }
}

/// The names a file imports from proptest: each name a `use` from
/// `proptest` or `prop` binds, renamed or not.
struct Imports {
    names: BTreeSet<String>,
}

impl Imports {
    /// The names `tree` binds, where it is under proptest.
    fn bound(&mut self, tree: &syn::UseTree, under: bool) {
        match tree {
            syn::UseTree::Path(path) => {
                let first = path.ident.to_string();
                self.bound(&path.tree, under || first == "proptest" || first == "prop");
            }
            syn::UseTree::Name(name) if under => {
                self.names.insert(name.ident.to_string());
            }
            syn::UseTree::Rename(rename) if under || rename.ident == "proptest" => {
                self.names.insert(rename.rename.to_string());
            }
            syn::UseTree::Group(group) => {
                for each in &group.items {
                    self.bound(each, under);
                }
            }
            _ => {}
        }
    }
}

impl<'ast> Visit<'ast> for Imports {
    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        self.bound(&item.tree, false);
    }
}

/// Whether a bound holds a float: a float literal, a path through `f32` or
/// `f64` or to one of the file's float constants, or a cast to a float.
struct Floating<'a> {
    constants: &'a BTreeSet<String>,
    found: bool,
}

impl<'ast> Visit<'ast> for Floating<'_> {
    fn visit_lit_float(&mut self, _: &'ast syn::LitFloat) {
        self.found = true;
    }

    fn visit_lit_int(&mut self, literal: &'ast syn::LitInt) {
        self.found |= is_float_type(literal.suffix());
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let names: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        self.found |= names.iter().any(|name| is_float_type(name))
            || names
                .last()
                .is_some_and(|last| self.constants.contains(last));
        visit::visit_path(self, path);
    }
}

/// The reader of a Rust file: every range of floats proptest takes for a
/// strategy.
struct Reader {
    constants: BTreeSet<String>,
    imports: BTreeSet<String>,
    places: Vec<Place>,
}

impl Reader {
    /// Whether `bound` holds a float.
    fn is_float(&self, bound: &syn::Expr) -> bool {
        let mut floating = Floating {
            constants: &self.constants,
            found: false,
        };
        floating.visit_expr(bound);
        floating.found
    }

    /// Whether the function a call names is proptest's that makes a
    /// strategy of its arguments.
    fn is_combinator(&self, function: &syn::Expr) -> bool {
        let syn::Expr::Path(path) = function else {
            return false;
        };
        let names: Vec<String> = path
            .path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        let first = names.first().map_or_default(String::as_str);
        let holds = names
            .last()
            .is_some_and(|last| HOLDERS.contains(&last.as_str()));
        !holds
            && (first == "proptest"
                || first == "prop"
                || self.imports.contains(first)
                || (names.len() == 1 && COMBINATORS.contains(&first)))
    }

    /// `strategy`, read as what proptest takes for one.
    fn strategy(&mut self, strategy: &syn::Expr) {
        match strategy {
            syn::Expr::Range(range) => {
                let float = [&range.start, &range.end]
                    .into_iter()
                    .flatten()
                    .any(|bound| self.is_float(bound));
                if float {
                    let span = match &range.limits {
                        syn::RangeLimits::HalfOpen(dots) => dots.spans[0],
                        syn::RangeLimits::Closed(dots) => dots.spans[0],
                    };
                    let (line, column) = syntax::place(span);
                    self.places.push((line, column, FOUND.to_owned()));
                }
                visit::visit_expr_range(self, range);
            }
            syn::Expr::Paren(syn::ExprParen { expr, .. })
            | syn::Expr::Group(syn::ExprGroup { expr, .. })
            | syn::Expr::Reference(syn::ExprReference { expr, .. }) => self.strategy(expr),
            syn::Expr::Tuple(tuple) => tuple.elems.iter().for_each(|each| self.strategy(each)),
            syn::Expr::Array(array) => array.elems.iter().for_each(|each| self.strategy(each)),
            syn::Expr::Block(block) => self.returned(&block.block),
            syn::Expr::If(branches) => {
                self.visit_expr(&branches.cond);
                self.returned(&branches.then_branch);
                if let Some((_, otherwise)) = &branches.else_branch {
                    self.strategy(otherwise);
                }
            }
            syn::Expr::Match(arms) => {
                self.visit_expr(&arms.expr);
                for arm in &arms.arms {
                    self.visit_pat(&arm.pat);
                    self.strategy(&arm.body);
                }
            }
            other => self.visit_expr(other),
        }
    }

    /// `block`, whose last expression is a strategy.
    fn returned(&mut self, block: &syn::Block) {
        for (index, statement) in block.stmts.iter().enumerate() {
            match statement {
                syn::Stmt::Expr(last, None) if index + 1 == block.stmts.len() => {
                    self.strategy(last);
                }
                other => self.visit_stmt(other),
            }
        }
    }

    /// The tokens of `proptest!` or `prop_compose!`: each binding's
    /// strategy in a parenthesised list -- a function's parameters, a
    /// closure's -- and each body, read as a block.
    fn bindings(&mut self, tokens: TokenStream) {
        for token in tokens {
            let TokenTree::Group(group) = token else {
                continue;
            };
            match group.delimiter() {
                Delimiter::Parenthesis => {
                    for part in parts(group.stream()) {
                        let Some(after) = part.iter().position(
                            |token| matches!(token, TokenTree::Ident(word) if word == "in"),
                        ) else {
                            continue;
                        };
                        self.parsed(part[after + 1..].iter().cloned().collect(), &part[after]);
                    }
                }
                Delimiter::Brace => {
                    let at = group.span();
                    match syn::parse2::<syn::Block>(TokenTree::Group(group).into()) {
                        Ok(block) => self.visit_block(&block),
                        Err(why) => self.unread(at, "a body", "a block", &why),
                    }
                }
                Delimiter::Bracket | Delimiter::None => {}
            }
        }
    }

    /// The tokens of `prop_oneof!`: each strategy, after its weight's `=>`
    /// where it has one.
    fn alternatives(&mut self, tokens: TokenStream) {
        for part in parts(tokens) {
            let weighed = part
                .windows(2)
                .position(|two| is_punct(Some(&two[0]), '=') && is_punct(Some(&two[1]), '>'));
            let start = weighed.map_or(0, |at| at + 2);
            // A part holds a token: an empty one is dropped.
            self.parsed(part[start..].iter().cloned().collect(), &part[0]);
        }
    }

    /// `tokens` read as a strategy, or the finding at `at` that they are no
    /// expression.
    fn parsed(&mut self, tokens: TokenStream, at: &TokenTree) {
        match syn::parse2::<syn::Expr>(tokens) {
            Ok(strategy) => self.strategy(&strategy),
            Err(why) => self.unread(at.span(), "a strategy", "an expression", &why),
        }
    }

    /// The finding at `at` that `what` cannot be read as `as_what`, for
    /// `why` (fail closed).
    fn unread(&mut self, at: proc_macro2::Span, what: &str, as_what: &str, why: &syn::Error) {
        let (line, column) = syntax::place(at);
        self.places.push((
            line,
            column,
            format!("{what} the rule cannot read as {as_what} ({why})"),
        ));
    }
}

/// `tokens` split at each `,` of their own level, each part's tokens in
/// order; an empty part dropped.
fn parts(tokens: TokenStream) -> Vec<Vec<TokenTree>> {
    let tokens: Vec<TokenTree> = tokens.into_iter().collect();
    tokens
        .split(|token| is_punct(Some(token), ','))
        .filter(|part| !part.is_empty())
        .map(<[TokenTree]>::to_vec)
        .collect()
}

/// Whether `output` is a strategy's type.
fn returns_strategy(output: &syn::ReturnType) -> bool {
    struct Named(bool);
    impl<'ast> Visit<'ast> for Named {
        fn visit_path_segment(&mut self, segment: &'ast syn::PathSegment) {
            self.0 |= STRATEGIES.iter().any(|name| segment.ident == *name);
            visit::visit_path_segment(self, segment);
        }
    }
    let mut named = Named(false);
    named.visit_return_type(output);
    named.0
}

impl<'ast> Visit<'ast> for Reader {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if self.is_combinator(&call.func) {
            for argument in &call.args {
                self.strategy(argument);
            }
        } else {
            visit::visit_expr_call(self, call);
        }
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let method = call.method.to_string();
        if method.starts_with("prop_") || METHODS.contains(&method.as_str()) {
            self.strategy(&call.receiver);
            for argument in &call.args {
                match argument {
                    syn::Expr::Closure(closure) if FLAT_MAPS.contains(&method.as_str()) => {
                        self.strategy(&closure.body);
                    }
                    other => self.visit_expr(other),
                }
            }
        } else {
            visit::visit_expr_method_call(self, call);
        }
    }

    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        if returns_strategy(&function.sig.output) {
            self.visit_signature(&function.sig);
            self.returned(&function.block);
        } else {
            visit::visit_item_fn(self, function);
        }
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if returns_strategy(&function.sig.output) {
            self.visit_signature(&function.sig);
            self.returned(&function.block);
        } else {
            visit::visit_impl_item_fn(self, function);
        }
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        let name = invoked
            .path
            .segments
            .last()
            .map_or_else(String::new, |segment| segment.ident.to_string());
        match name.as_str() {
            "proptest" | "prop_compose" => self.bindings(invoked.tokens.clone()),
            "prop_oneof" => self.alternatives(invoked.tokens.clone()),
            // Any other macro's tokens, where they are expressions: a
            // strategy made inside an assertion's or a vector's.
            _ => {
                let parser =
                    syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated;
                if let Ok(expressions) = parser.parse2(invoked.tokens.clone()) {
                    for expression in &expressions {
                        self.visit_expr(expression);
                    }
                }
            }
        }
    }
}

/// Every range of floats proptest takes for a strategy in the crates and
/// the fuzz targets.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        let within = within_crate(path);
        if !is_rust(path)
            || path == CHARACTERISATION
            || DATA.iter().any(|data| within.starts_with(data))
        {
            continue;
        }
        // Every place the rule reads is named by `prop` or `Strategy`: a
        // file with neither has none.
        let named = |word: &[u8]| bytes.windows(word.len()).any(|window| window == word);
        if !named(b"prop") && !named(b"Strategy") {
            continue;
        }
        let file = match syntax::read(path, bytes, ID) {
            Ok(file) => file,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let mut constants = Constants {
            names: BTreeSet::new(),
        };
        constants.visit_file(&file);
        let mut imports = Imports {
            names: BTreeSet::new(),
        };
        imports.visit_file(&file);
        let mut reader = Reader {
            constants: constants.names,
            imports: imports.names,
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
    findings
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a property test draws a float from a range by atomos_testkit::floats::within, never \
            by proptest's sampler of a range of floats",
    verifies: &[],
    // A construction (decision 0279): the testkit's strategy is the one way,
    // and no property test bypasses it.
    class: Class::Construction,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a binding of proptest! drawn from a range of floats",
            files: &[(
                "crates/atomos-alpha/tests/properties.rs",
                "proptest! {\n    #[test]\n    fn drawn_from_a_fixture(count in 0..9_u32, share in 0.0_f32..1.0) {}\n}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/properties.rs",
                line: 3,
                says: "a range of floats as a property test's strategy",
            }]),
        },
        Breaker {
            name: "an inclusive range of a float constant of the file, in a test module",
            files: &[(
                "crates/atomos-alpha/src/lib.rs",
                "const TOP: f64 = 2.0;\n#[cfg(test)]\nmod tests {\n    use proptest::prelude::*;\n    \
                 proptest! {\n        #[test]\n        fn drawn_from_a_fixture(x in 0..=super::TOP) {}\n    }\n}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 7,
                says: "a range of floats as a property test's strategy",
            }]),
        },
        Breaker {
            name: "a range of floats in a collection, a tuple and an array",
            files: &[(
                "crates/atomos-alpha/tests/properties.rs",
                "fn s() -> impl Strategy<Value = Vec<(f32, [f32; 1])>> {\n    \
                 proptest::collection::vec((0..1, [-1.0_f32..=1.0]), 0..5)\n}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/properties.rs",
                line: 2,
                says: "a range of floats as a property test's strategy",
            }]),
        },
        Breaker {
            name: "a function imported from proptest under another name",
            files: &[(
                "crates/atomos-alpha/tests/properties.rs",
                "use proptest::collection::vec as many;\nfn f() { let _ = many(f64::MIN..f64::MAX, 3); }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/properties.rs",
                line: 2,
                says: "a range of floats as a property test's strategy",
            }]),
        },
        Breaker {
            name: "a range of floats mapped, and one a closure flat-maps to",
            files: &[(
                "crates/atomos-alpha/tests/properties.rs",
                "fn f() {\n    let _ = (0.0..1e6).prop_map(f64::exp);\n    \
                 let _ = (0..9_u8).prop_flat_map(|top| 0.0..f64::from(top));\n}",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/tests/properties.rs",
                    line: 2,
                    says: "a range of floats as a property test's strategy",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/properties.rs",
                    line: 3,
                    says: "a range of floats as a property test's strategy",
                },
            ]),
        },
        Breaker {
            name: "prop_oneof! with a weighed range of floats",
            files: &[(
                "crates/atomos-alpha/tests/properties.rs",
                "fn s() -> BoxedStrategy<f64> {\n    prop_oneof![Just(1.0), 3 => 0_f64..1_f64].boxed()\n}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/properties.rs",
                line: 2,
                says: "a range of floats as a property test's strategy",
            }]),
        },
        Breaker {
            name: "prop_compose! binding a float from a range of casts, in a fuzz target",
            files: &[(
                "fuzz/targets/check_alpha.rs",
                "prop_compose! {\n    fn point(scale: f64)(x in 0..(9 as f32)) -> f32 { x * scale as f32 }\n}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/check_alpha.rs",
                line: 2,
                says: "a range of floats as a property test's strategy",
            }]),
        },
        Breaker {
            name: "a range in the branch of a function that returns a strategy",
            files: &[(
                "crates/atomos-alpha/tests/properties.rs",
                "fn s(wide: bool) -> SBoxedStrategy<f64> {\n    \
                 if wide { (-1.0e9..1.0e9).sboxed() } else { match 1 { _ => { (0.0..=1.0).sboxed() } } }\n}",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/tests/properties.rs",
                    line: 2,
                    says: "a range of floats as a property test's strategy",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/properties.rs",
                    line: 2,
                    says: "a range of floats as a property test's strategy",
                },
            ]),
        },
        Breaker {
            name: "a strategy made in a proptest! body, inside an assertion",
            files: &[(
                "crates/atomos-alpha/tests/properties.rs",
                "proptest! {\n    #[test]\n    fn drawn_from_a_fixture(x in 0..9_u8) {\n        \
                 prop_assert!(prop::collection::vec(0.0..1.0, 1).new_tree(&mut r).is_ok());\n    }\n}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/properties.rs",
                line: 4,
                says: "a range of floats as a property test's strategy",
            }]),
        },
        Breaker {
            name: "a binding's strategy that is no expression",
            files: &[(
                "crates/atomos-alpha/tests/properties.rs",
                "proptest! {\n    #[test]\n    fn drawn_from_a_fixture(x in => 1) {}\n}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/properties.rs",
                line: 3,
                says: "a strategy the rule cannot read as an expression",
            }]),
        },
        Breaker {
            name: "a range of a static and an associated constant, in an if without an else of a \
                   method that returns a strategy",
            files: &[(
                "crates/atomos-alpha/tests/properties.rs",
                "static LOW: f32 = 0.0;\nstruct Draw;\nimpl Draw {\n    const HIGH: f32 = 1.0;\n    \
                 fn drawn(wide: bool) -> BoxedStrategy<f32> { if wide { (LOW..Self::HIGH).boxed() } }\n}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/properties.rs",
                line: 5,
                says: "a range of floats as a property test's strategy",
            }]),
        },
        Breaker {
            name: "a proptest! body that is no block",
            files: &[(
                "crates/atomos-alpha/tests/properties.rs",
                "proptest! {\n    #[test]\n    fn drawn_from_a_fixture(x in 0..9_u8) { let }\n}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/properties.rs",
                line: 3,
                says: "a body the rule cannot read as a block",
            }]),
        },
        Breaker {
            name: "a file that does not parse",
            files: &[(
                "crates/atomos-alpha/tests/properties.rs",
                "proptest! { fn drawn_from_a_fixture( }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/tests/properties.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the shared strategy, integer ranges and ranges that are no strategy",
        files: &[
            (
                "crates/atomos-alpha/tests/properties.rs",
                "use atomos_testkit::floats;\nuse proptest::prelude::*;\nconst TOP: u32 = 9;\n\
                     proptest! {\n    #[test]\n    fn drawn_from_a_fixture(\n        share in floats::within(0.0_f32..1.0),\n        \
                     count in 0..TOP,\n        pairs in proptest::collection::vec((0_u8..9, floats::within(-1.0..=1.0)), 0..5),\n    \
                     ) {\n        prop_assert!((0.0..1.0).contains(&share));\n        \
                     for step in 0..count { let _ = &[0.5, 1.5][..]; let _ = step; }\n        \
                     let _ = match share { 0.0..=0.5 => 1, _ => 2 };\n    }\n}\n\
                     fn s() -> impl Strategy<Value = f64> {\n    let wide = 0.0..1.0;\n    \
                     floats::within(wide).prop_map(|x| x * 2.0)\n}\n\
                     fn g() -> bool { (0.0..=1.0).contains(&0.5) }\n",
            ),
            (
                "crates/atomos-alpha/src/lib.rs",
                "pub fn clamp(x: f64) -> f64 { if (0.0..1.0).contains(&x) { x } else { 0.0 } }",
            ),
            (
                "crates/atomos-alpha/tests/fixtures/rust/broken.rs",
                "proptest! { fn drawn_from_a_fixture(x in 0.0..1.0) }",
            ),
            (
                "crates/atomos-alpha/tests/golden/strategy.rs",
                "fn f() { proptest::collection::vec(0.0..1.0, 1) }",
            ),
            ("crates/atomos-alpha/src/plain.rs", "fn f( {"),
            (
                CHARACTERISATION,
                "use proptest::strategy::Strategy;\n#[test]\n\
                 fn sampled() { let _ = (1.0_f32..=2.0).new_tree(&mut runner); }",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::{CHARACTERISATION, RULE, parts};
    use crate::Tree;

    #[test]
    fn what_it_finds_says_where_and_why() {
        let found = (RULE.check)(&RULE.breakers.all()[0].tree());
        assert_eq!(
            found.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                "crates/atomos-alpha/tests/properties.rs:3:64: a range of floats as a property \
                 test's strategy, which proptest 1.12.0 draws by a sampler whose debug assertion \
                 fails at random (measurement 0361); draw it by \
                 atomos_testkit::floats::within(range) (C-TESTCODE-6)"
            ]
        );
    }

    #[test]
    fn each_range_of_a_breaker_is_found_at_its_place() {
        let at = |index: usize| {
            (RULE.check)(&RULE.breakers.all()[index].tree())
                .iter()
                .map(|finding| (finding.line, finding.column))
                .collect::<Vec<_>>()
        };
        assert_eq!(at(1), [(7, 39)]);
        assert_eq!(at(2), [(2, 47)]);
        assert_eq!(at(4), [(2, 17), (3, 46)]);
        assert_eq!(at(5), [(2, 38)]);
        assert_eq!(at(7), [(2, 22), (2, 70)]);
        assert_eq!(at(10), [(5, 64)]);
        assert_eq!(at(11), [(3, 43)]);
    }

    #[test]
    fn a_body_it_cannot_read_is_said() {
        let found = (RULE.check)(&RULE.breakers.all()[11].tree());
        let said: Vec<String> = found.iter().map(ToString::to_string).collect();
        assert!(
            said.len() == 1
                && said[0].starts_with(
                    "crates/atomos-alpha/tests/properties.rs:3:43: a body the rule cannot read \
                     as a block ("
                ),
            "{said:?}"
        );
    }

    #[test]
    fn a_range_proptest_takes_for_a_value_is_none() {
        // `Just` holds its value -- imported by its name or reached by its
        // path -- and the testkit's strategy is no call of proptest's.
        let mut tree = Tree::new();
        tree.insert(
            "crates/atomos-alpha/tests/properties.rs",
            "use proptest::strategy::Just;\nfn f() { let _ = (Just(0.0..1.0), \
             proptest::strategy::Just(0.5..1.0), atomos_testkit::floats::within(1.0..2.0)); }",
        );
        assert_eq!((RULE.check)(&tree), []);
    }

    #[test]
    fn the_characterisation_of_the_defect_is_the_one_file_that_may_draw_from_a_range() {
        // The same range in the exempted file and beside it: found beside.
        let source = "use proptest::strategy::Strategy;\n#[test]\n\
                      fn sampled() { let _ = (1.0_f32..=2.0).new_tree(&mut runner); }";
        let beside = "crates/atomos-testkit/tests/sampler.rs";
        let mut tree = Tree::new();
        tree.insert(CHARACTERISATION, source);
        tree.insert(beside, source);
        let found: Vec<(String, usize)> = (RULE.check)(&tree)
            .into_iter()
            .map(|finding| (finding.path, finding.line))
            .collect();
        assert_eq!(found, [(beside.to_owned(), 3)]);
    }

    #[test]
    fn a_list_is_split_at_its_own_commas() {
        let tokens: proc_macro2::TokenStream = "a, (b, c),, d e,".parse().expect("tokens");
        let lengths: Vec<usize> = parts(tokens).iter().map(Vec::len).collect();
        assert_eq!(lengths, [1, 1, 2]);
    }
}
