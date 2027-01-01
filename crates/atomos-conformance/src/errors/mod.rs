// SPDX-License-Identifier: Apache-2.0

//! The rules of an error's form: its name, its making, its cause and where
//! a signature names it.
//!
//! - [`RESULTS`], **C-ERROR-1** (§5d rule 22, decision 0286): every
//!   `Result` in a signature of the workspace's code names its error, both
//!   its parameters.
//! - [`NAMES`], **§5d rule 16**: outside the tests, no type of a crate's
//!   `src/` is named `...Error` but `Error` itself; a further error beside
//!   a module's `Error` is named for its condition.
//! - [`IMPLS`], **§5d rule 22 impls**: outside the tests, every error type
//!   of a crate's `src/` is declared in `atomos_error::error!`: none
//!   implements `Error` by hand, but in a file `ci/hand-written-errors.tsv`
//!   lists with its reason; the list equals the files that do.
//! - [`STRINGS`], **§5d rule 22 strings**: outside the tests and
//!   `atomos-cli`, no function of a library's `src/` returns a `String` or
//!   a `&str` as its error, but one `ci/string-errors.tsv` lists; the list
//!   equals the functions that do.
//! - [`CAUSES`], **§6 causes**: no message of an error type
//!   `atomos_error::error!` declares, in any Rust file, prints a field its
//!   error also returns as `source()`.
//! - [`BINDINGS`], **§5d rule 16 bindings**: a value is bound as the word
//!   for what it is -- an error as `error`, a reason as `why` -- and nothing
//!   as `e` or `err`, in every Rust file, the tests' too; it reads tokens.
//! - [`CHAINS`], **§5d rule 39**: an error reported or made text is said
//!   whole, by `atomos_error::said`; and [`SECRET_CAUSES`], **§6 secret
//!   causes**: no error of a crate a secret passes through holds a cause of
//!   another crate's that could say its input. Both read tokens.
//! - [`BOUNDARY`], **§6 boundary**: outside atomos-cli and atomos-error,
//!   no Rust file names `atomos_error::Error` or `atomos_error::Context`,
//!   the command line's error, nor takes the crate whole; it reads tokens.
//!
//! Each reads a file as the compiler reads it, by `syn` ([`read`]), where
//! the shell script's checks read its text with regular expressions and a
//! few lines of Python each: a comment, a string and a character literal
//! are no code, an item is the item it is however its lines run, and a
//! file the rule cannot read is a finding rather than a pass. What is test
//! code is the one predicate of the crate ([`TestCode`] for a file,
//! [`is_test`] for an item within one). Each rule's own page says where it
//! departs from the check it ports. One departure is common to all four:
//! the items and the impls a macro writes from its tokens are not read --
//! an item within a `macro_rules!` body, or within the tokens a macro is
//! called with, is no syntax but the macro's, which review holds, where the
//! shell's reading of the text saw the words in it.
//!
//! [`read`]: crate::syntax
//! [`is_test`]: crate::syntax

mod bindings;
mod boundary;
pub(crate) mod causes;
mod chains;
mod impls;
mod names;
mod results;
mod strings;

use syn::visit::Visit;

use crate::secrets::is_tests;
use crate::syntax::{self, is_rust, is_test, unraw, within_crate};
use crate::test_code::{CRATES, TestCode};
use crate::unsafety::links;
use crate::{Finding, Tree};

pub(crate) use bindings::BINDINGS;
pub(crate) use boundary::BOUNDARY;
pub(crate) use causes::CAUSES;
pub(crate) use chains::{RULE as CHAINS, SECRET_CAUSES};
pub(crate) use impls::IMPLS;
pub(crate) use names::NAMES;
pub(crate) use results::RULE as RESULTS;
pub(crate) use strings::STRINGS;

/// A place that breaks a rule in a file: its line, its column, and what is
/// wrong there.
type Place = (usize, usize, String);

/// Every Rust file of a crate's `src/` that is its product, as
/// [`TestCode`] tells it from the tests: what [`NAMES`], [`IMPLS`] and
/// [`STRINGS`] read.
fn sources<'a>(
    tree: &'a Tree,
    code: &'a TestCode,
) -> impl Iterator<Item = (&'a str, &'a [u8])> + 'a {
    tree.under(&[CRATES]).filter(|(path, _)| {
        is_rust(path) && within_crate(path).starts_with("src/") && code.is_product(path)
    })
}

/// Each file of `files`, read, and what `judge` finds in it, as findings of
/// `paragraph`; a file the rule cannot read is one, and so is a symbolic
/// link to a Rust file under `places`, which the compiler follows and no
/// rule reads. Beside them, the files it could not read, whose rows of a
/// list are then no rows left over: one finding for one cause.
fn judged<'a>(
    tree: &Tree,
    places: &[&str],
    files: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    paragraph: &'static str,
    mut judge: impl FnMut(&'a str, &syn::File) -> Vec<Place>,
) -> (Vec<Finding>, Vec<&'a str>) {
    let mut findings = links(tree, places, paragraph);
    let mut unread = Vec::new();
    for (path, bytes) in files {
        match syntax::read(path, bytes, paragraph) {
            Err(finding) => {
                findings.push(finding);
                unread.push(path);
            }
            Ok(file) => findings.extend(judge(path, &file).into_iter().map(
                |(line, column, message)| Finding {
                    path: path.to_owned(),
                    line,
                    column,
                    rule: paragraph,
                    message,
                },
            )),
        }
    }
    (findings, unread)
}

/// What the product's code of a file declares, its tests' passed over: an
/// item, an impl's or a trait's item, under `#[test]` or a test's `cfg`,
/// with all within it.
#[derive(Default)]
struct Declared<'ast> {
    /// The name of every type it declares: a struct, an enum, a union, a
    /// type alias, a trait's associated type and a foreign type. An impl's
    /// associated type is none: its trait names it.
    types: Vec<&'ast syn::Ident>,
    /// Every impl of a trait.
    impls: Vec<&'ast syn::ItemImpl>,
    /// Every function, with the impl or the trait it is within, the
    /// innermost: the name of the impl's type or of the trait, or nothing.
    functions: Vec<(String, &'ast syn::Signature)>,
    /// The impls and traits the visit is within, outermost first, each by
    /// its owner's name.
    owners: Vec<String>,
}

impl<'ast> Declared<'ast> {
    /// What `file` declares.
    fn of(file: &'ast syn::File) -> Self {
        let mut declared = Self::default();
        declared.visit_file(file);
        declared
    }

    /// `signature`, a function's, within the innermost owner.
    fn function(&mut self, signature: &'ast syn::Signature) {
        let owner = self.owners.last().cloned().unwrap_or_default();
        self.functions.push((owner, signature));
    }
}

impl<'ast> Visit<'ast> for Declared<'ast> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if !is_tests(item) {
            syn::visit::visit_item(self, item);
        }
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        let attributes: &[syn::Attribute] = match item {
            syn::ImplItem::Const(item) => &item.attrs,
            syn::ImplItem::Fn(item) => &item.attrs,
            syn::ImplItem::Type(item) => &item.attrs,
            syn::ImplItem::Macro(item) => &item.attrs,
            _ => &[],
        };
        if !is_test(attributes) {
            syn::visit::visit_impl_item(self, item);
        }
    }

    fn visit_trait_item(&mut self, item: &'ast syn::TraitItem) {
        let attributes: &[syn::Attribute] = match item {
            syn::TraitItem::Const(item) => &item.attrs,
            syn::TraitItem::Fn(item) => &item.attrs,
            syn::TraitItem::Type(item) => &item.attrs,
            syn::TraitItem::Macro(item) => &item.attrs,
            _ => &[],
        };
        if !is_test(attributes) {
            syn::visit::visit_trait_item(self, item);
        }
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        self.types.push(&item.ident);
        syn::visit::visit_item_struct(self, item);
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        self.types.push(&item.ident);
        syn::visit::visit_item_enum(self, item);
    }

    fn visit_item_union(&mut self, item: &'ast syn::ItemUnion) {
        self.types.push(&item.ident);
        syn::visit::visit_item_union(self, item);
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        self.types.push(&item.ident);
        syn::visit::visit_item_type(self, item);
    }

    fn visit_trait_item_type(&mut self, item: &'ast syn::TraitItemType) {
        self.types.push(&item.ident);
        syn::visit::visit_trait_item_type(self, item);
    }

    fn visit_foreign_item_type(&mut self, item: &'ast syn::ForeignItemType) {
        self.types.push(&item.ident);
        syn::visit::visit_foreign_item_type(self, item);
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if item.trait_.is_some() {
            self.impls.push(item);
        }
        self.owners.push(owner(&item.self_ty));
        syn::visit::visit_item_impl(self, item);
        self.owners.pop();
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        self.owners.push(unraw(&item.ident));
        syn::visit::visit_item_trait(self, item);
        self.owners.pop();
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.function(&item.sig);
        syn::visit::visit_item_fn(self, item);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.function(&item.sig);
        syn::visit::visit_impl_item_fn(self, item);
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        self.function(&item.sig);
        syn::visit::visit_trait_item_fn(self, item);
    }

    fn visit_foreign_item_fn(&mut self, item: &'ast syn::ForeignItemFn) {
        self.function(&item.sig);
        syn::visit::visit_foreign_item_fn(self, item);
    }
}

/// The name an impl of `kind` is listed under: the last name of its type
/// before its generic arguments -- `Remembering` of `store::Remembering<T>`,
/// `Foo` of `&'a Foo`, `Box` of `Box<Foo>`, a trait object's last trait's,
/// a tuple's last element's -- or nothing, for a type that has no name:
/// `()`, a function pointer, a qualified path.
fn owner(kind: &syn::Type) -> String {
    match kind {
        syn::Type::Path(path) if path.qself.is_none() => named(&path.path),
        syn::Type::Reference(reference) => owner(&reference.elem),
        syn::Type::Ptr(pointer) => owner(&pointer.elem),
        syn::Type::Paren(inner) => owner(&inner.elem),
        syn::Type::Slice(slice) => owner(&slice.elem),
        syn::Type::Array(array) => owner(&array.elem),
        syn::Type::Tuple(tuple) => tuple.elems.last().map_or_default(owner),
        syn::Type::TraitObject(object) => object
            .bounds
            .iter()
            .rev()
            .find_map(|bound| match bound {
                syn::TypeParamBound::Trait(bound) => Some(named(&bound.path)),
                _ => None,
            })
            .unwrap_or_default(),
        _ => String::new(),
    }
}

/// The last name of `path` before its first generic arguments: `Box` of
/// `Box<Foo>`, `Foo` of `a::Foo`.
fn named(path: &syn::Path) -> String {
    path.segments
        .iter()
        .position(|segment| !segment.arguments.is_none())
        .map_or_else(|| path.segments.last(), |at| path.segments.get(at))
        .map_or_default(|segment| unraw(&segment.ident))
}

#[cfg(test)]
mod tests {
    use syn::visit::Visit as _;

    use super::{Declared, owner, sources};
    use crate::Tree;
    use crate::test_code::TestCode;

    /// Verifies: REQ-CI-42. Technique: partition (a type of every kind
    /// that names one). Oracle: specification -- the check it ports read
    /// `struct`, `enum`, `union` and `type` followed by a name; a type is
    /// named where it is declared, and an impl's associated type where its
    /// trait declares it.
    #[test]
    fn every_kind_of_type_is_declared_by_its_name_and_a_test_s_is_passed_over() {
        let file: syn::File = syn::parse_str(
            "struct A; enum B {} union C { c: u8 } type D = u8;\n\
             trait E { type F; #[cfg(test)] type G; fn h() { struct I; } }\n\
             extern \"C\" { type J; }\nimpl E for A { type F = u8; #[test] fn k() { struct L; } }\n\
             #[cfg(test)] struct M;\n#[cfg(test)] mod tests { struct N; }\n\
             fn o() { struct P; }",
        )
        .expect("a file");
        let declared = Declared::of(&file);
        let names: Vec<String> = declared.types.iter().map(ToString::to_string).collect();
        assert_eq!(names, ["A", "B", "C", "D", "F", "I", "J", "P"]);
        assert_eq!(declared.impls.len(), 1);
        assert!(declared.owners.is_empty(), "every owner is left as entered");
    }

    /// Verifies: REQ-CI-42. Technique: partition (a function free, in an
    /// impl, in a trait, nested in a method, foreign). Oracle: specification
    /// -- `ci/string-errors.tsv`'s header: `<Type>::` before a function in
    /// an impl or a trait, the innermost.
    #[test]
    fn a_function_is_owned_by_the_innermost_impl_or_trait_around_it() {
        let file: syn::File = syn::parse_str(
            "fn free() {}\nimpl<T> a::Store<T> { fn put() { fn helper() {} } }\n\
             trait r#Keeps { fn keep(); #[cfg(test)] fn tested(); }\n\
             impl Keeps for Store { fn keep() { impl Inner { fn deep() {} } fn after() {} } }\n\
             extern \"C\" { fn foreign(); }\nimpl Plain { #[cfg(test)] const C: u8 = 0; \
             #[cfg(test)] fn gone() {} #[cfg(test)] type T = u8; #[cfg(test)] m!(); }\n\
             trait Hidden { #[cfg(test)] const C: u8; #[cfg(test)] m!(); }",
        )
        .expect("a file");
        let declared = Declared::of(&file);
        let named: Vec<String> = declared
            .functions
            .iter()
            .map(|(owner, signature)| format!("{owner}::{}", signature.ident))
            .collect();
        assert_eq!(
            named,
            [
                "::free",
                "Store::put",
                "Store::helper",
                "Keeps::keep",
                "Store::keep",
                "Inner::deep",
                "Store::after",
                "::foreign"
            ]
        );
        // A trait's impl is held; an inherent impl is not.
        assert_eq!(declared.impls.len(), 1);
    }

    /// Verifies: REQ-CI-42. Technique: boundary (an impl's and a trait's
    /// item syn keeps as tokens). Oracle: specification -- tokens syn does
    /// not read as an item declare nothing, and are no test's.
    #[test]
    fn an_item_kept_as_tokens_declares_nothing() {
        let in_an_impl = syn::ImplItem::Verbatim(proc_macro2::TokenStream::new());
        let in_a_trait = syn::TraitItem::Verbatim(proc_macro2::TokenStream::new());
        let mut declared = Declared::default();
        declared.visit_impl_item(&in_an_impl);
        declared.visit_trait_item(&in_a_trait);
        assert!(declared.types.is_empty() && declared.functions.is_empty());
    }

    /// Verifies: REQ-CI-42. Technique: partition (each kind of type an
    /// impl may be of). Oracle: specification -- the check it ports took
    /// the last word of the impl's type before its first `<`.
    #[test]
    fn an_impl_is_owned_by_the_last_name_of_its_type_before_its_arguments() {
        for (kind, said) in [
            ("a::Foo", "Foo"),
            ("Foo<T>", "Foo"),
            ("Box<Foo>", "Box"),
            ("a::Foo<T>::Bar", "Foo"),
            ("&'a mut Foo", "Foo"),
            ("*const Foo", "Foo"),
            ("(Foo)", "Foo"),
            ("[Foo]", "Foo"),
            ("[Foo; 4]", "Foo"),
            ("(A, B)", "B"),
            ("()", ""),
            ("dyn Fn() + Send", "Send"),
            ("dyn Send + 'static", "Send"),
            ("r#Foo", "Foo"),
            ("<T as Trait>::X", ""),
            ("fn()", ""),
        ] {
            let kind: syn::Type = syn::parse_str(kind).expect("a type");
            assert_eq!(owner(&kind), said);
        }
    }

    /// Verifies: REQ-CI-42. Technique: partition (a product file, a test's
    /// file, a build script, a file beside the crates). Oracle:
    /// specification -- the check it ports read `crates/*/src/*.rs`
    /// outside the tests.
    #[test]
    fn the_sources_are_the_product_files_of_the_crates_src() {
        let mut tree = Tree::new();
        for (path, text) in [
            (
                "crates/a/src/lib.rs",
                "#[cfg(test)]\nmod tests;\nmod plan;\n",
            ),
            ("crates/a/src/plan.rs", ""),
            ("crates/a/src/tests.rs", ""),
            ("crates/a/src/notes.md", ""),
            ("crates/a/build.rs", ""),
            ("crates/a/tests/case.rs", ""),
            ("fuzz/targets/read.rs", ""),
        ] {
            tree.insert(path, text);
        }
        let code = TestCode::of(&tree);
        let read: Vec<&str> = sources(&tree, &code).map(|(path, _)| path).collect();
        assert_eq!(read, ["crates/a/src/lib.rs", "crates/a/src/plan.rs"]);
    }
}
