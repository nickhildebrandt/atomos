// SPDX-License-Identifier: Apache-2.0

//! Where each function of a Rust file lies, and its body: what the CI's
//! selection of tests by the functions they ran reads of a file
//! (`atomos_ci::selection`, roadmap M0.614).
//!
//! A test that never ran a function cannot see a change made inside that
//! function's body alone -- so long as the change stays inside the body,
//! the compiler runs none of it, and nothing outside the body is changed
//! with it. Everything else a file holds -- an item's signature, its
//! attributes, a type, a constant, a macro, a `use` -- can change what
//! every function that names it does, and the selection takes it as a
//! change of the crate. This module says which lines are which, read by
//! `syn` as the compiler reads them:
//!
//! - [`Function`]: an item with a body -- a free function, a method of an
//!   `impl` or a trait's provided one, a function nested in another's body
//!   -- by its name within the file ([`Function::name`]), the lines of its
//!   whole item, its attributes among them, and the lines of its body's
//!   braces. A function the compiler may run itself, while it builds -- a
//!   `const fn`, or one within a constant's or a static's expression -- is
//!   [`Function::evaluated`]: its body's change can change a constant
//!   every user of it holds, which no test's run shows.
//! - [`Bodies::place`]: where a change lies, by the lines it alters or the
//!   gap it inserts in: within one function's body and nothing else
//!   ([`Place::Body`]), or not ([`Place::Outside`]) -- in a signature, on a
//!   body's own brace lines, in an item nested in a body that is no
//!   function (a constant, a type, an `impl`, whose users may lie
//!   anywhere), or outside every function.
//!
//! A function's name is its path within the file: the inline modules it is
//! in, the type and trait of the `impl` it belongs to (`<Map as
//! Display>::fmt`), and for a function nested in another's body, the
//! other's name with `()` (`outer()::inner`), which no path of Rust's
//! writes, so that no module's function has the name of a nested one. Two
//! functions of one name in one file -- each under its own `cfg` -- share
//! it: a reader takes both.

use std::ops::RangeInclusive;

use syn::spanned::Spanned as _;
use syn::visit::Visit;

use crate::syntax;

/// A function with a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    /// Its name within the file (the module's documentation says how it
    /// is written).
    pub name: String,
    /// The lines of its whole item: its first attribute's to its closing
    /// brace's.
    pub lines: RangeInclusive<usize>,
    /// The line of its body's opening brace.
    pub opening: usize,
    /// The line of its body's closing brace.
    pub closing: usize,
    /// Whether the compiler may run it while it builds: a `const fn`, or
    /// one within a constant's or a static's expression.
    pub evaluated: bool,
}

/// What a file's lines are.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Bodies {
    /// Every function with a body, in the order of their items.
    pub functions: Vec<Function>,
    /// The lines of each item nested in a function's body that is no
    /// function: a constant, a static, a type, an `impl`, a `use`, a
    /// macro's definition.
    pub nested: Vec<RangeInclusive<usize>>,
}

/// Where a change lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// Within the body of the function of this index of
    /// [`Bodies::functions`], and of nothing nested in it.
    Body(usize),
    /// Anywhere else.
    Outside,
}

atomos_error::error! {
    /// Why a file's functions could not be read.
    #[error("{path} is no Rust whose functions can be read: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unread {
        /// The file.
        pub path: String,
        /// Why, as the reader of Rust says it.
        pub why: String,
    }
}

/// The finding's rule an unreadable file is said under: none of the rules,
/// since no rule reads the functions' bodies.
const READER: &str = "bodies";

/// The functions of the Rust file at `path` of `bytes`.
///
/// # Errors
///
/// [`Unread`] where it is no Rust the compiler reads, or it nests past
/// what a reader of the repository reads ([`syntax::DEEPEST`]).
pub fn read(path: &str, bytes: &[u8]) -> Result<Bodies, Unread> {
    let file = syntax::read(path, bytes, READER).map_err(|finding| Unread {
        path: path.to_owned(),
        why: finding.message,
    })?;
    let mut visitor = Visitor {
        text: std::str::from_utf8(bytes).unwrap_or_default(),
        ..Visitor::default()
    };
    visitor.visit_file(&file);
    Ok(visitor.found)
}

/// Frees the places of every span the syntax reader made on this thread:
/// proc-macro2 keeps each file it reads, never freeing it, and counts the
/// bytes of all of them in 32 bits -- a thread that reads more than 4 GiB
/// of source, as a replay over many changes does, overflows it. Called
/// only where no span of the thread is held: [`read`] and [`properties`]
/// hand back lines and names, never spans.
pub fn forget_spans() {
    proc_macro2::extra::invalidate_current_thread_spans();
}

/// Where the Rust file at `path` of `bytes` draws inputs at random, read
/// by [`properties`]: what runs anew on every run of its tests.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Properties {
    /// The property tests' names: every function a `proptest!` invocation
    /// declares, by its name alone -- a property test's name is held to be
    /// no other test's or module's (`ci/legacy.sh`'s
    /// `check_property_names`).
    pub names: Vec<String>,
    /// Each line that names proptest's `TestRunner` -- a test, or a helper
    /// of tests, that runs a strategy by itself.
    pub runners: Vec<usize>,
}

/// Where the Rust file at `path` of `bytes` draws inputs at random: none
/// where the file is no Rust a reader of the repository reads.
#[must_use]
pub fn properties(path: &str, bytes: &[u8]) -> Properties {
    let Ok(file) = syntax::read(path, bytes, READER) else {
        return Properties::default();
    };
    let mut found = Properties::default();
    found.visit_file(&file);
    found
}

impl<'ast> Visit<'ast> for Properties {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        if let Some(segment) = path
            .segments
            .iter()
            .find(|segment| segment.ident == "TestRunner")
        {
            self.runners.push(first(segment.ident.span()));
        }
        syn::visit::visit_path(self, path);
    }

    fn visit_macro(&mut self, invoked: &'ast syn::Macro) {
        if invoked
            .path
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "proptest")
        {
            let tokens: Vec<proc_macro2::TokenTree> = invoked.tokens.clone().into_iter().collect();
            for pair in tokens.windows(2) {
                if let [
                    proc_macro2::TokenTree::Ident(keyword),
                    proc_macro2::TokenTree::Ident(name),
                ] = pair
                    && keyword == "fn"
                {
                    self.names.push(syntax::unraw(name));
                }
            }
        }
        syn::visit::visit_macro(self, invoked);
    }
}

impl Bodies {
    /// The innermost function whose item holds the line `line`, by its
    /// index of [`Bodies::functions`]: where a function the build compiled
    /// starts, as its profile's record says it, or a closure written in it.
    #[must_use]
    pub fn function_at(&self, line: usize) -> Option<usize> {
        self.functions
            .iter()
            .enumerate()
            .filter(|(_, function)| function.lines.contains(&line))
            .max_by_key(|(_, function)| *function.lines.start())
            .map(|(index, _)| index)
    }

    /// Where a change lies that alters `lines` -- each a line of the file,
    /// from one -- or, where it alters none, inserts after the line `gap`
    /// (nought: before the first): [`Place::Body`] where every line, or
    /// the gap, is within one function's body, the function the innermost
    /// item around it, and [`Place::Outside`] otherwise.
    #[must_use]
    pub fn place(&self, lines: &[usize], gap: usize) -> Place {
        let mut found: Option<usize> = None;
        let mut agree = |place: Place| match (place, found) {
            (Place::Outside, _) => false,
            (Place::Body(index), None) => {
                found = Some(index);
                true
            }
            (Place::Body(index), Some(first)) => index == first,
        };
        if lines.is_empty() {
            if !agree(self.gap(gap)) {
                return Place::Outside;
            }
        } else {
            for &line in lines {
                if !agree(self.line(line)) {
                    return Place::Outside;
                }
            }
        }
        found.map_or(Place::Outside, Place::Body)
    }

    /// Where the line `line` lies: in the body of the innermost function
    /// whose item holds it, where no nested item that is no function is
    /// within that body around it and the line is none of the braces'.
    fn line(&self, line: usize) -> Place {
        self.innermost(
            |lines| lines.contains(&line),
            |function| function.opening < line && line < function.closing,
        )
    }

    /// Where a gap after the line `gap` lies: within the body of the
    /// innermost function whose item holds the gap -- after its opening
    /// brace's line, before its closing brace's -- where no nested item
    /// that is no function holds it too.
    fn gap(&self, gap: usize) -> Place {
        self.innermost(
            |lines| *lines.start() <= gap && gap < *lines.end(),
            |function| function.opening <= gap && gap < function.closing,
        )
    }

    /// The place of what `holds` says an item's lines hold: the innermost
    /// such item -- the one that starts last; a nested item that is no
    /// function wins against the function it is nested in -- and then,
    /// where it is a function, whether `within` says it lies in the body.
    fn innermost(
        &self,
        holds: impl Fn(&RangeInclusive<usize>) -> bool,
        within: impl Fn(&Function) -> bool,
    ) -> Place {
        let function = self
            .functions
            .iter()
            .enumerate()
            .filter(|(_, function)| holds(&function.lines))
            .max_by_key(|(_, function)| *function.lines.start());
        let nested = self
            .nested
            .iter()
            .filter(|lines| holds(lines))
            .map(|lines| *lines.start())
            .max();
        match (function, nested) {
            (Some((index, function)), nested)
                if nested.is_none_or(|nested| nested < *function.lines.start())
                    && within(function) =>
            {
                Place::Body(index)
            }
            _ => Place::Outside,
        }
    }
}

/// The context an item is read in.
#[derive(Debug, Clone, Default)]
struct Context {
    /// The name its path starts with: the modules, the `impl` and the
    /// function it is in, joined by `::`.
    prefix: String,
    /// The type and trait of the `impl` it is in, written `<Type as
    /// Trait>` or `<Type>`.
    implementation: Option<String>,
    /// Whether it is within a function's body.
    in_function: bool,
    /// Whether the compiler may run it.
    evaluated: bool,
}

/// What reads a file's functions.
#[derive(Debug, Default)]
struct Visitor<'t> {
    /// The file's text.
    text: &'t str,
    /// The context of the items being read.
    context: Context,
    /// What was found.
    found: Bodies,
}

/// What `text` writes over `span`, without its white space: `Map<K, V>`
/// as `Map<K,V>`.
fn written(text: &str, span: proc_macro2::Span) -> String {
    text.get(span.byte_range())
        .unwrap_or_default()
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect()
}

/// The line a span starts on.
fn first(span: proc_macro2::Span) -> usize {
    span.start().line
}

/// The line a span ends on.
fn last(span: proc_macro2::Span) -> usize {
    span.end().line
}

impl Visitor<'_> {
    /// The name of an item `name` in the current context.
    fn named(&self, name: &str) -> String {
        let mut named = self.context.prefix.clone();
        if let Some(implementation) = &self.context.implementation {
            if !named.is_empty() {
                named.push_str("::");
            }
            named.push_str(implementation);
        }
        if !named.is_empty() {
            named.push_str("::");
        }
        named.push_str(name);
        named
    }

    /// A function of the name `name`, whose item spans `item`, its body
    /// `block`, `constant` where it is a `const fn`: noted, and its body
    /// read in a context of its own.
    fn function(
        &mut self,
        name: &str,
        item: proc_macro2::Span,
        block: &syn::Block,
        constant: bool,
    ) {
        let name = self.named(name);
        let evaluated = self.context.evaluated || constant;
        self.found.functions.push(Function {
            name: name.clone(),
            lines: first(item)..=last(item),
            opening: first(block.brace_token.span.open()),
            closing: first(block.brace_token.span.close()),
            evaluated,
        });
        let outer = std::mem::replace(
            &mut self.context,
            Context {
                prefix: format!("{name}()"),
                implementation: None,
                in_function: true,
                evaluated,
            },
        );
        self.visit_block(block);
        self.context = outer;
    }

    /// An item that is no function, spanning `item`: noted where it is
    /// nested in a function's body.
    fn other(&mut self, item: proc_macro2::Span) {
        if self.context.in_function {
            self.found.nested.push(first(item)..=last(item));
        }
    }

    /// What `read` reads in a context in which the compiler runs it: a
    /// constant's or a static's expression.
    fn evaluating(&mut self, read: impl FnOnce(&mut Self)) {
        let was = std::mem::replace(&mut self.context.evaluated, true);
        read(self);
        self.context.evaluated = was;
    }
}

impl<'ast> Visit<'ast> for Visitor<'_> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        match item {
            syn::Item::Fn(function) => self.function(
                &function.sig.ident.to_string(),
                function.span(),
                &function.block,
                function.sig.constness.is_some(),
            ),
            syn::Item::Mod(module) => {
                self.other(module.span());
                let inner = Context {
                    prefix: self.named(&module.ident.to_string()),
                    implementation: None,
                    ..self.context.clone()
                };
                let outer = std::mem::replace(&mut self.context, inner);
                syn::visit::visit_item_mod(self, module);
                self.context = outer;
            }
            syn::Item::Impl(implementation) => {
                self.other(implementation.span());
                let written = match &implementation.trait_ {
                    Some((path, _)) => format!(
                        "<{} as {}>",
                        written(self.text, implementation.self_ty.span()),
                        written(self.text, path.span())
                    ),
                    None => format!("<{}>", written(self.text, implementation.self_ty.span())),
                };
                let outer = self.context.implementation.replace(written);
                syn::visit::visit_item_impl(self, implementation);
                self.context.implementation = outer;
            }
            syn::Item::Trait(definition) => {
                self.other(definition.span());
                let written = format!("<dyn {}>", definition.ident);
                let outer = self.context.implementation.replace(written);
                syn::visit::visit_item_trait(self, definition);
                self.context.implementation = outer;
            }
            syn::Item::Const(constant) => {
                self.other(constant.span());
                self.evaluating(|visitor| syn::visit::visit_item_const(visitor, constant));
            }
            syn::Item::Static(fixed) => {
                self.other(fixed.span());
                self.evaluating(|visitor| syn::visit::visit_item_static(visitor, fixed));
            }
            other => {
                self.other(other.span());
                syn::visit::visit_item(self, other);
            }
        }
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        match item {
            syn::ImplItem::Fn(method) => self.function(
                &method.sig.ident.to_string(),
                method.span(),
                &method.block,
                method.sig.constness.is_some(),
            ),
            syn::ImplItem::Const(constant) => {
                self.evaluating(|visitor| syn::visit::visit_impl_item_const(visitor, constant));
            }
            other => syn::visit::visit_impl_item(self, other),
        }
    }

    fn visit_trait_item(&mut self, item: &'ast syn::TraitItem) {
        match item {
            syn::TraitItem::Fn(method) => match &method.default {
                Some(block) => self.function(
                    &method.sig.ident.to_string(),
                    method.span(),
                    block,
                    method.sig.constness.is_some(),
                ),
                None => syn::visit::visit_trait_item_fn(self, method),
            },
            syn::TraitItem::Const(constant) => {
                self.evaluating(|visitor| syn::visit::visit_trait_item_const(visitor, constant));
            }
            other => syn::visit::visit_trait_item(self, other),
        }
    }

    fn visit_type_array(&mut self, array: &'ast syn::TypeArray) {
        self.evaluating(|visitor| syn::visit::visit_type_array(visitor, array));
    }

    fn visit_expr_repeat(&mut self, repeat: &'ast syn::ExprRepeat) {
        self.visit_expr(&repeat.expr);
        self.evaluating(|visitor| visitor.visit_expr(&repeat.len));
    }

    fn visit_expr_const(&mut self, block: &'ast syn::ExprConst) {
        self.evaluating(|visitor| syn::visit::visit_expr_const(visitor, block));
    }

    fn visit_variant(&mut self, variant: &'ast syn::Variant) {
        self.evaluating(|visitor| syn::visit::visit_variant(visitor, variant));
    }
}

#[cfg(test)]
mod tests {
    //! Verifies: M0.614 (a change inside a function's body is
    //! that function's alone, every other change the crate's).

    use super::{Bodies, Function, Place, properties, read};

    /// The functions of `text`, read as a file of a crate.
    fn bodies(text: &str) -> Bodies {
        read("crates/a/src/lib.rs", text.as_bytes()).expect("Rust")
    }

    /// The names of the functions of `text`, in order.
    fn names(text: &str) -> Vec<String> {
        bodies(text)
            .functions
            .into_iter()
            .map(|function| function.name)
            .collect()
    }

    // Technique: specification-based partition over the items a function
    // lives in; oracle: the naming rule of the module's documentation.
    #[test]
    fn a_function_is_named_by_its_modules_its_impl_and_the_function_it_is_nested_in() {
        let text = "\
fn free() {}
mod outer {
    mod inner {
        fn deep() {}
    }
}
struct Map;
impl Map {
    fn get(&self) {}
}
impl std::fmt::Display for Map {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn helper() {}
        Ok(())
    }
}
trait Shape {
    fn area(&self) -> u32 { 0 }
    fn sides(&self) -> u32;
}
";
        assert_eq!(
            names(text),
            [
                "free",
                "outer::inner::deep",
                "<Map>::get",
                "<Map as std::fmt::Display>::fmt",
                "<Map as std::fmt::Display>::fmt()::helper",
                "<dyn Shape>::area",
            ]
        );
    }

    // Technique: boundary values of a body's lines; oracle: the braces'
    // lines as the file is written.
    #[test]
    fn a_function_s_item_starts_at_its_first_attribute_and_its_body_at_its_brace() {
        let text = "\
/// Documented.
#[inline]
fn f(
    a: u32,
) -> u32 {
    a
}
";
        assert_eq!(
            bodies(text).functions,
            [Function {
                name: "f".to_owned(),
                lines: 1..=7,
                opening: 5,
                closing: 7,
                evaluated: false,
            }]
        );
    }

    // Technique: partition over the contexts the compiler evaluates;
    // oracle: the reference's constant contexts.
    #[test]
    fn a_function_the_compiler_may_run_is_evaluated_and_no_other() {
        let text = "\
const fn constant() -> u32 { 1 }
const C: u32 = { const fn inside() -> u32 { 2 } inside() };
static S: [u8; { fn length() -> usize { 3 } length() }] = [0; 3];
fn run() -> u32 { 4 }
impl X { const fn method() -> u32 { 5 } fn plain() {} }
";
        let evaluated: Vec<(String, bool)> = bodies(text)
            .functions
            .into_iter()
            .map(|function| (function.name, function.evaluated))
            .collect();
        assert_eq!(
            evaluated,
            [
                ("constant".to_owned(), true),
                ("inside".to_owned(), true),
                ("length".to_owned(), true),
                ("run".to_owned(), false),
                ("<X>::method".to_owned(), true),
                ("<X>::plain".to_owned(), false),
            ]
        );
    }

    /// A file of a function with a nested function and a nested constant.
    const NESTED: &str = "\
fn outer() -> u32 {
    let a = 1;
    fn inner() -> u32 {
        2
    }
    const LIMIT: u32 = 3;
    a + inner() + LIMIT
}
";

    // Technique: partition over where a line lies; oracle: the module's
    // definition of a body.
    #[test]
    fn a_line_is_in_the_body_of_the_innermost_function_or_outside() {
        let found = bodies(NESTED);
        let at = |line: usize| found.place(&[line], 0);
        // The signature and the braces' lines are no body's.
        assert_eq!(at(1), Place::Outside);
        assert_eq!(at(8), Place::Outside);
        assert_eq!(at(2), Place::Body(0));
        assert_eq!(at(7), Place::Body(0));
        // The nested function's own body is its own, its signature not.
        assert_eq!(at(4), Place::Body(1));
        assert_eq!(at(3), Place::Outside);
        // A nested item that is no function is anyone's.
        assert_eq!(at(6), Place::Outside);
        // Outside every item.
        assert_eq!(at(9), Place::Outside);
    }

    // Technique: partition over a change's lines; oracle: a change is one
    // function's only where all its lines are.
    #[test]
    fn a_change_is_a_body_s_only_where_all_its_lines_are_that_body_s() {
        let found = bodies(NESTED);
        assert_eq!(found.place(&[2, 7], 0), Place::Body(0));
        assert_eq!(found.place(&[2, 4], 0), Place::Outside);
        assert_eq!(found.place(&[2, 6], 0), Place::Outside);
    }

    // Technique: boundary values of an insertion's gap; oracle: a gap is
    // in a body from just after its opening brace to just before its
    // closing one.
    #[test]
    fn an_insertion_is_in_a_body_from_after_its_opening_to_before_its_closing() {
        let found = bodies(NESTED);
        assert_eq!(found.place(&[], 0), Place::Outside);
        assert_eq!(found.place(&[], 1), Place::Body(0));
        assert_eq!(found.place(&[], 2), Place::Body(0));
        assert_eq!(found.place(&[], 7), Place::Body(0));
        assert_eq!(found.place(&[], 8), Place::Outside);
        assert_eq!(found.place(&[], 3), Place::Body(1));
        assert_eq!(found.place(&[], 5), Place::Body(0));
        assert_eq!(found.place(&[], 6), Place::Body(0));
    }

    // Technique: partition over where a line lies; oracle: the innermost
    // function's item, its attributes and signature among its lines.
    #[test]
    fn a_line_belongs_to_the_innermost_function_whose_item_holds_it() {
        let found = bodies(NESTED);
        assert_eq!(found.function_at(1), Some(0));
        assert_eq!(found.function_at(3), Some(1));
        assert_eq!(found.function_at(6), Some(0));
        assert_eq!(found.function_at(9), None);
        // Its spans freed, the thread reads the next file as the first.
        super::forget_spans();
        assert_eq!(bodies(NESTED), found);
    }

    // Technique: partition over where a test is declared and how it draws
    // its inputs; oracle: proptest's macro, whose functions are the
    // property tests, and the lines that name its runner.
    #[test]
    fn a_property_test_is_a_function_a_proptest_invocation_declares() {
        let text = "\
proptest! {
    #[test]
    fn fixture_drawn_at_the_top(value in 0u8..) {}
    fn r#type(value in 0u8..) {}
}
mod tests {
    proptest::proptest! {
        fn fixture_drawn_in_a_module(value in 0u8..) {}
    }
    #[test]
    fn fixed() { assert!(true); }
    #[test]
    fn drawn() {
        let mut runner = proptest::test_runner::TestRunner::default();
        let _ = <TestRunner>::deterministic();
    }
}
";
        let found = properties("crates/a/src/lib.rs", text.as_bytes());
        assert_eq!(
            found.names,
            [
                "fixture_drawn_at_the_top",
                "type",
                "fixture_drawn_in_a_module"
            ]
        );
        assert_eq!(found.runners, [14, 15]);
        assert_eq!(
            properties("crates/a/src/lib.rs", b"fn ("),
            super::Properties::default()
        );
    }

    // Technique: partition over the items an implementation, a trait and a
    // body may hold, the compiler's contexts among them; oracle: the
    // module's naming -- an implementation within a module named within it.
    #[test]
    fn every_kind_of_item_is_read_and_only_bodies_are_functions() {
        let text = "\
mod m {
    pub struct X;
    impl X {
        const K: usize = 1;
        type T = u8;
        fn f() {}
    }
}
trait Shape {
    const N: usize;
    type Item;
    fn area(&self) -> f64 {
        1.0
    }
}
enum E {
    A = 1,
}
fn g() {
    let _ = const { 1 + 1 };
}
";
        let names: Vec<String> = bodies(text)
            .functions
            .into_iter()
            .map(|function| function.name)
            .collect();
        assert_eq!(names, ["m::<X>::f", "<dyn Shape>::area", "g"]);
    }

    // Technique: error guessing; oracle: the compiler refuses the text.
    #[test]
    fn a_file_that_is_no_rust_is_unread() {
        let unread = read("crates/a/src/lib.rs", b"fn (").expect_err("no Rust");
        assert_eq!(unread.path, "crates/a/src/lib.rs");
    }
}
