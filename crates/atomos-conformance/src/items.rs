// SPDX-License-Identifier: Apache-2.0

//! An item of a file, named by its place in the file: the one way the lists
//! of debts name a function (`ci/pauses.tsv`, `ci/polls.tsv`, C-TEST-44 and
//! C-CODE-44) and the owner table names the item it grants a lift in
//! (`ci/owners.tsv`, C-OWNERS-1, §7a rule 17).
//!
//! A function is named by its inline modules, its type -- `<Type as
//! Trait>` in a trait's implementation -- and, inside another function, that
//! one's name: `tests::S::waits`, `<Pipe as Read>::read`, `outer::inner`.
//! A place outside every function is named by the modules and the type it
//! stands in -- `tests`, `tests::S`, `<Pipe as Read>` -- and the top of the
//! file by nothing; the owner table names a constant or a static it grants
//! as it names a function, and a function inside one as the lists of debts
//! do, by the function alone. A struct, an enum, a type alias or an
//! associated constant is no item of its own here: a place in it is its
//! module's or its type's. An item covers what is named by its name or begins with
//! its name and `::`, so that the module `tests` covers each of its
//! functions, and a function the functions inside it.

/// What joins the words of an item's name.
const JOIN: &str = "::";

/// Where a reader of a file's syntax tree stands: the inline modules, the
/// types and traits and the functions around it, the innermost last.
#[derive(Debug, Default)]
pub(crate) struct Place {
    /// The inline modules.
    modules: Vec<String>,
    /// The types and traits whose items are read.
    owners: Vec<String>,
    /// The functions, each by its whole name.
    functions: Vec<String>,
    /// The types and traits set aside while a function that is no method
    /// is read: a function inside a method is none of the type's.
    set_aside: Vec<Vec<String>>,
    /// The constants and statics, each by its whole name: an item a lift
    /// stands in, which names no function inside it.
    kept: Vec<String>,
}

impl Place {
    /// The name of the function the reader stands in, where it stands in
    /// one.
    pub(crate) fn function(&self) -> Option<&str> {
        self.functions.last().map(String::as_str)
    }

    /// Whether the reader stands in an item a row can grant: a function, a
    /// constant or a static. A module, a type, a trait or an
    /// implementation is none: its grant would admit every function in
    /// it.
    pub(crate) fn in_grantable(&self) -> bool {
        self.function().is_some() || !self.kept.is_empty()
    }

    /// The name of the item the reader stands in: its function's, else its
    /// modules' and its type's, the file's top the empty name.
    pub(crate) fn named(&self) -> String {
        match self.function().or(self.kept.last().map(String::as_str)) {
            Some(named) => named.to_owned(),
            None => self.outside(None),
        }
    }

    /// The modules and the type, then `name` where there is one, joined.
    fn outside(&self, name: Option<&str>) -> String {
        let mut words: Vec<&str> = self.modules.iter().map(String::as_str).collect();
        words.extend(self.owners.last().map(String::as_str));
        words.extend(name);
        words.join(JOIN)
    }

    /// The function `name` entered: a method of the type it stands in, or
    /// one inside a function, `free` where it is an item of its own -- a
    /// module's or another function's -- whose name no type takes.
    pub(crate) fn enter_function(&mut self, name: &syn::Ident, free: bool) {
        if free {
            self.set_aside.push(std::mem::take(&mut self.owners));
        }
        let named = self.inner(name);
        self.functions.push(named);
    }

    /// The name of the item `name` where the reader stands: inside its
    /// function, else beside its modules and its type.
    fn inner(&self, name: &syn::Ident) -> String {
        match self.function() {
            Some(outer) => format!("{outer}{JOIN}{name}"),
            None => self.outside(Some(&name.to_string())),
        }
    }

    /// The constant or the static `name` entered: an item a lift stands in,
    /// which names no function inside it, so that a function there is
    /// named as the lists of debts name it.
    pub(crate) fn enter_kept(&mut self, name: &syn::Ident) {
        let named = self.inner(name);
        self.kept.push(named);
    }

    /// The constant or the static last entered left.
    pub(crate) fn leave_kept(&mut self) {
        self.kept.pop();
    }

    /// The function last entered left, `free` as it was entered.
    pub(crate) fn leave_function(&mut self, free: bool) {
        self.functions.pop();
        if free {
            self.owners = self.set_aside.pop().unwrap_or_default();
        }
    }

    /// The inline module `name` entered.
    pub(crate) fn enter_module(&mut self, name: &syn::Ident) {
        self.modules.push(name.to_string());
    }

    /// The module last entered left.
    pub(crate) fn leave_module(&mut self) {
        self.modules.pop();
    }

    /// The implementation `block` entered: its items are its type's,
    /// `<Type as Trait>`'s where it implements a trait.
    pub(crate) fn enter_impl(&mut self, block: &syn::ItemImpl) {
        let own = type_named(&block.self_ty);
        self.owners.push(match &block.trait_ {
            Some((implemented, _)) => format!("<{own} as {}>", last(implemented)),
            None => own,
        });
    }

    /// The trait `block` entered: its items are its own.
    pub(crate) fn enter_trait(&mut self, block: &syn::ItemTrait) {
        self.owners.push(block.ident.to_string());
    }

    /// The implementation or the trait last entered left.
    pub(crate) fn leave_owner(&mut self) {
        self.owners.pop();
    }
}

/// Whether the item named `item` covers what is named `named`: the same
/// name, or one that begins with it and `::`. The file's top covers
/// nothing but itself.
pub(crate) fn covers(item: &str, named: &str) -> bool {
    named
        .strip_prefix(item)
        .is_some_and(|rest| rest.is_empty() || (!item.is_empty() && rest.starts_with(JOIN)))
}

/// Whether `name` is an item's name as [`Place`] writes one: words joined by
/// `::`, each a word of Rust's, a type's name of an implementation of its
/// own (`[u8]`, `dyn Trait`) or `<Type as Trait>` (`<&Type as Trait>` for a
/// reference, `<[u8] as Trait>` for a slice), none empty.
pub(crate) fn is_named(name: &str) -> bool {
    !name.is_empty()
        && name.split(JOIN).all(|part| {
            is_type_named(part)
                || part
                    .strip_prefix('<')
                    .and_then(|rest| rest.strip_suffix('>'))
                    .and_then(|inner| inner.rsplit_once(" as "))
                    .is_some_and(|(own, implemented)| is_type_named(own) && is_word(implemented))
        })
}

/// The last word of `path`.
fn last(path: &syn::Path) -> String {
    path.segments
        .last()
        .map_or_else(String::new, |segment| segment.ident.to_string())
}

/// The name an implementation's own type gives its items: a path's last
/// word, a reference's its referent's behind `&` -- an implementation for
/// `&S` is `<&S as Trait>` --, a pointer's behind `*const ` or `*mut `, a
/// slice's `[T]`, an array's `[T; N]` (its length a number or a
/// constant's word, else `_`), a tuple's `(A, B)`, a trait object's `dyn
/// Trait` (its first trait's, whatever lifetime stands before it) and the
/// never type's `!`, a parenthesised type its own; any other type -- a
/// function's pointer, a macro's -- is `_`.
fn type_named(own: &syn::Type) -> String {
    match own {
        syn::Type::Path(type_path) => last(&type_path.path),
        syn::Type::Reference(reference) => format!("&{}", type_named(&reference.elem)),
        syn::Type::Ptr(pointer) => format!(
            "*{} {}",
            if matches!(pointer.mutability, syn::PointerMutability::Mut(_)) {
                "mut"
            } else {
                "const"
            },
            type_named(&pointer.elem)
        ),
        syn::Type::Slice(slice) => format!("[{}]", type_named(&slice.elem)),
        syn::Type::Array(array) => {
            let length = match &array.len {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Int(number),
                    ..
                }) => number.base10_digits().to_owned(),
                syn::Expr::Path(path) => last(&path.path),
                _ => "_".to_owned(),
            };
            format!("[{}; {length}]", type_named(&array.elem))
        }
        syn::Type::Tuple(tuple) => {
            let elements: Vec<String> = tuple.elems.iter().map(type_named).collect();
            match elements.as_slice() {
                [one] => format!("({one},)"),
                _ => format!("({})", elements.join(", ")),
            }
        }
        syn::Type::Paren(inner) => type_named(&inner.elem),
        syn::Type::TraitObject(object) => {
            let traits = object.bounds.iter().find_map(|bound| match bound {
                syn::TypeParamBound::Trait(implemented) => Some(last(&implemented.path)),
                _ => None,
            });
            format!("dyn {}", traits.unwrap_or_default())
        }
        syn::Type::Never(_) => "!".to_owned(),
        _ => "_".to_owned(),
    }
}

/// Whether `name` is a type's name as [`type_named`] writes one.
fn is_type_named(name: &str) -> bool {
    let inside = |open: char, close: char| {
        name.strip_prefix(open)
            .and_then(|rest| rest.strip_suffix(close))
    };
    if is_word(name) || name == "!" || name == "_" {
        return true;
    }
    if let Some(rest) = name
        .strip_prefix('&')
        .or_else(|| name.strip_prefix("*const "))
        .or_else(|| name.strip_prefix("*mut "))
    {
        return is_type_named(rest);
    }
    if let Some(implemented) = name.strip_prefix("dyn ") {
        return is_word(implemented);
    }
    if let Some(inner) = inside('[', ']') {
        return match top_level(inner, "; ").as_slice() {
            [element] => is_type_named(element),
            [element, length] => is_type_named(element) && is_word(length),
            _ => false,
        };
    }
    inside('(', ')').is_some_and(|inner| {
        inner.is_empty()
            || inner
                .strip_suffix(',')
                .map_or_else(|| top_level(inner, ", "), |one| vec![one])
                .into_iter()
                .all(is_type_named)
    })
}

/// `text` cut at each `separator` that stands in no bracket of its.
fn top_level<'t>(text: &'t str, separator: &str) -> Vec<&'t str> {
    let mut parts = Vec::new();
    let (mut depth, mut start) = (0_usize, 0);
    for (at, character) in text.char_indices() {
        match character {
            '[' | '(' => depth += 1,
            ']' | ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && text[at..].starts_with(separator) => {
                parts.push(&text[start..at]);
                start = at + separator.len();
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
}

/// Whether `word` is a word of Rust's: letters, digits and `_`, at least
/// one.
fn is_word(word: &str) -> bool {
    !word.is_empty()
        && word
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
}

#[cfg(test)]
mod tests {
    use syn::visit::Visit;

    use super::{Place, covers, is_named};

    /// What a reader of the file names each function and each attribute
    /// `#[here]` it meets in: the [`Place`] driven as the rules drive it.
    #[derive(Default)]
    struct Names {
        place: Place,
        said: Vec<String>,
    }

    impl<'ast> Visit<'ast> for Names {
        fn visit_attribute(&mut self, attribute: &'ast syn::Attribute) {
            if attribute.path().is_ident("here") {
                self.said.push(format!("here {}", self.place.named()));
            }
        }

        fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
            self.place.enter_module(&module.ident);
            syn::visit::visit_item_mod(self, module);
            self.place.leave_module();
        }

        fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
            self.place.enter_function(&function.sig.ident, true);
            self.said.push(self.place.named());
            syn::visit::visit_item_fn(self, function);
            self.place.leave_function(true);
        }

        fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
            self.place.enter_function(&function.sig.ident, false);
            self.said.push(self.place.named());
            syn::visit::visit_impl_item_fn(self, function);
            self.place.leave_function(false);
        }

        fn visit_trait_item_fn(&mut self, function: &'ast syn::TraitItemFn) {
            self.place.enter_function(&function.sig.ident, false);
            self.said.push(self.place.named());
            syn::visit::visit_trait_item_fn(self, function);
            self.place.leave_function(false);
        }

        fn visit_item_impl(&mut self, block: &'ast syn::ItemImpl) {
            self.place.enter_impl(block);
            syn::visit::visit_item_impl(self, block);
            self.place.leave_owner();
        }

        fn visit_item_trait(&mut self, block: &'ast syn::ItemTrait) {
            self.place.enter_trait(block);
            syn::visit::visit_item_trait(self, block);
            self.place.leave_owner();
        }
    }

    /// Verifies: REQ-CI-59. Technique: partition (a function of a module,
    /// a type, a trait's implementation, a reference's, a slice's, an
    /// array's, a unit's, a tuple's, a trait object's, a pointer's, the
    /// never type's and a function pointer's, one inside a function and
    /// inside a method; places outside every function). Oracle: specification (the names the lists of debts
    /// write).
    /// Each function and each place is named by its modules, its type and
    /// the function around it.
    #[test]
    fn each_place_is_named_by_its_modules_its_type_and_its_function() {
        let file: syn::File = syn::parse_str(
            "#![here]\nfn free() {}\nmod tests {\n    #[here]\n    #[derive(Debug)]\n    struct S;\n    #[here]\n    impl S {\n        fn waits(&self) {\n            #[here]\n            let _ = 1;\n            fn inner() {}\n        }\n    }\n    impl Read for &S {\n        fn read(&self) {}\n    }\n    impl Read for [u8] {\n        fn read(&self) {}\n    }\n    impl Index for [[S; 4]; N] {\n        fn index(&self) {}\n    }\n    impl Meter for () {\n        fn m(&self) {}\n    }\n    impl Meter for (S,) {\n        fn m(&self) {}\n    }\n    impl Meter for ((S, &S), [u8]) {\n        fn m(&self) {}\n    }\n    impl dyn Waits + '_ {\n        fn f(&self) {}\n    }\n    impl dyn 'static + Waits {\n        fn g(&self) {}\n    }\n    impl Meter for *mut S {\n        fn m(&self) {}\n    }\n    impl Meter for *const (S) {\n        fn m(&self) {}\n    }\n    impl Meter for ! {\n        fn m(&self) {}\n    }\n    impl Meter for [S; 2 + 2] {\n        fn m(&self) {}\n    }\n    impl Meter for fn(u8) {\n        fn m(&self) {}\n    }\n    trait Waits {\n        fn waits(&self) {}\n    }\n}\nfn outer() {\n    struct T;\n    impl T {\n        fn method(&self) {}\n    }\n}\n",
        )
        .expect("the file parsed");
        let mut names = Names::default();
        names.visit_file(&file);
        assert_eq!(
            names.said,
            [
                "here ",
                "free",
                "here tests",
                "here tests::S",
                "tests::S::waits",
                "here tests::S::waits",
                "tests::S::waits::inner",
                "tests::<&S as Read>::read",
                "tests::<[u8] as Read>::read",
                "tests::<[[S; 4]; N] as Index>::index",
                "tests::<() as Meter>::m",
                "tests::<(S,) as Meter>::m",
                "tests::<((S, &S), [u8]) as Meter>::m",
                "tests::dyn Waits::f",
                "tests::dyn Waits::g",
                "tests::<*mut S as Meter>::m",
                "tests::<*const S as Meter>::m",
                "tests::<! as Meter>::m",
                "tests::<[S; _] as Meter>::m",
                "tests::<_ as Meter>::m",
                "tests::Waits::waits",
                "outer",
                "outer::method",
            ]
        );
    }

    /// Verifies: REQ-CI-59. Technique: boundary (the same name, one word
    /// more, a name that only begins alike, the file's top). Oracle:
    /// specification.
    /// An item covers its own name and what lies inside it, and nothing
    /// whose name only begins alike; the file's top covers itself alone.
    #[test]
    fn an_item_covers_what_lies_inside_it_and_no_other() {
        assert!(covers("tests", "tests"));
        assert!(covers("tests", "tests::S::waits"));
        assert!(covers("<S as Read>", "<S as Read>::read"));
        assert!(!covers("tests", "tests_more::f"));
        assert!(!covers("tests::f", "tests"));
        assert!(covers("", ""));
        assert!(!covers("", "f"));
    }

    /// Verifies: REQ-CI-57. Technique: partition (words, implementations
    /// for each kind of type, and names no reader writes). Oracle:
    /// specification.
    /// A name is words joined by `::`, a trait's implementation among them,
    /// each for whatever type it is written, and nothing else.
    #[test]
    fn an_item_s_name_is_words_and_implementations_joined() {
        for name in [
            "f",
            "tests::S::waits",
            "<Pipe as Read>::read",
            "<&S as Read>",
            "tests::<[u8] as Read>::read",
            "<[[S; 4]; N] as Index>::index",
            "<() as Meter>",
            "<(S,) as Meter>",
            "<((S, &S), [u8]) as Meter>::m",
            "dyn Waits::f",
            "<*mut S as Meter>",
            "<*const &S as Meter>",
            "<! as Meter>",
            "<_ as Meter>",
        ] {
            assert!(is_named(name), "{name}");
        }
        for name in [
            "",
            "a::",
            "::a",
            "a b",
            "<S>",
            "<S as >",
            "<S as Read",
            "a-b",
            "< as Read>::read",
            "<[u8 as Read>",
            "<[u8; 4; 2] as Read>",
            "<[u8; a b] as Read>",
            "<(S, ) as Read>",
            "<dyn  as Read>",
            "<*S as Read>",
        ] {
            assert!(!is_named(name), "{name}");
        }
    }
}
