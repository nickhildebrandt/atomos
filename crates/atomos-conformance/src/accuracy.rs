// SPDX-License-Identifier: Apache-2.0

//! §7, the accuracy statement: every function that returns a number which
//! may be rounded says, in the first paragraph of its documentation,
//! how far its result may lie from the exact one.
//!
//! MPFR states correct rounding for every function it offers and proves it
//! against a reference (its `tests/tgeneric.c`); a caller reads the
//! contract where it reads the function. atomos holds its own rounded
//! arithmetic to the same: the crates and types `ci/accuracy.tsv` lists
//! are held, and a crate that returns rounded numbers enters the list with
//! the block that states its contracts -- until then a debt the list
//! records by name, never an exemption by silence.
//!
//! [`RULE`]: of every inherent `impl` of a listed type in its crate's
//! `src/`, outside the tests, every function -- a `const fn` too, and
//! whatever its visibility: a `pub(crate)` or private one is held as a
//! `pub` one, for a caller inside the crate reads the same contract and a
//! narrowed visibility is no exemption -- whose return type names `Self`
//! or a type the list names for that crate, wherever in the type (an
//! `Option`, a `Result`, a tuple, a reference), carries exactly one
//! documentation line `Accuracy: <form>`, in its documentation's first
//! paragraph, the form one of four:
//!
//! - `exact`: no rounding at all;
//! - `correctly rounded (nearest, ties to even)`: the exact result rounded
//!   once to the precision asked;
//! - `within <n> ulp`, `<n>` digits with an optional `.digits`: a proven
//!   bound, its reason given after it;
//! - `no bound: <reason>`: no bound holds for every operand -- a rounding
//!   before the last, a cancellation -- and the reason, which may say
//!   where one of the other forms holds, is not left out;
//!
//! and after the first three forms nothing, or their qualification after a
//! space, `.`, `,`, `;` or `:`. Every function that states no bound is a
//! row of `ci/accuracy-unbounded.tsv`, and every row names such a function:
//! a row only ever leaves the list, so that a function that has had a
//! bound cannot fall back to the weakest form unseen. A row of the list that names a crate without a `src/`,
//! or a type its crate does not define outside its tests, is a finding:
//! the list names what exists. A missing list and a file of a listed crate
//! that is no Rust are findings too (fail closed).
//!
//! What it cannot see, said: a function that rounds and returns no listed
//! type -- an `f64`, a `String` of digits -- which the list holds when its
//! type enters it, and review until then.

use std::collections::{BTreeMap, BTreeSet};

use atomos_tsv::{Fields, Form, Refused};
use syn::visit::{self, Visit};

use crate::syntax::{self, is_rust, is_test, place};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of the rule (decision 0279).
const ID: &str = "C-ACCURACY-1";

/// The list of the crates and types held, from the repository's root.
const LIST: &str = "ci/accuracy.tsv";

/// The list of the functions held that state no bound, from the
/// repository's root: a row each, and a row only ever leaves it -- when its
/// function gains a bound, which it then keeps.
const UNBOUNDED: &str = "ci/accuracy-unbounded.tsv";

/// What the rule reads: the lists, and the crates the first names.
const PLACES: &[&str] = &["crates/", LIST, UNBOUNDED];

/// What starts a statement of the fourth form, the weakest.
const NO_BOUND: &str = "Accuracy: no bound:";

/// The four forms, as a finding names them.
const FORMS: &str = "`Accuracy: exact`, `Accuracy: correctly rounded (nearest, ties to even)`, \
                     `Accuracy: within <n> ulp` or `Accuracy: no bound: <reason>`";

/// What starts a statement of the accuracy.
const KEY: &str = "Accuracy:";

/// A place in a file, and what is wrong there.
type Place = (usize, usize, String);

/// What follows a bound `<digits>[.<digits>] ulp` at the start of `bound`;
/// none where no bound starts it.
fn after_bound(bound: &str) -> Option<&str> {
    let digits = |text: &str| {
        text.find(|character: char| !character.is_ascii_digit())
            .unwrap_or(text.len())
    };
    let whole = digits(bound);
    if whole == 0 {
        return None;
    }
    let mut rest = &bound[whole..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let places = digits(fraction);
        if places == 0 {
            return None;
        }
        rest = &fraction[places..];
    }
    rest.strip_prefix(" ulp")
}

/// Whether `stated`, what follows `Accuracy: `, is one of the four forms:
/// one of the first three followed by nothing or by its qualification
/// after a space, `.`, `,`, `;` or `:`, or `no bound:` and its reason.
fn is_form(stated: &str) -> bool {
    if let Some(reason) = stated.strip_prefix("no bound:") {
        return reason.starts_with(' ') && !reason.trim().is_empty();
    }
    let rest = stated
        .strip_prefix("exact")
        .or_else(|| stated.strip_prefix("correctly rounded (nearest, ties to even)"))
        .or_else(|| stated.strip_prefix("within ").and_then(after_bound));
    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '.', ',', ';', ':']))
}

/// A line of a function's documentation that states its accuracy.
struct Statement {
    /// Its line in the file, from one.
    line: usize,
    /// Its column, from one.
    column: usize,
    /// Its text, its leading whitespace trimmed.
    text: String,
    /// Whether it lies in the documentation's first paragraph.
    first: bool,
}

/// The lines of `attributes`' documentation -- `///`, `/** */` and
/// `#[doc = "..."]` alike -- that state an accuracy, each with whether it
/// lies in the first paragraph: the lines from the first that is not empty
/// to the next that is.
fn statements(attributes: &[syn::Attribute]) -> Vec<Statement> {
    let mut statements = Vec::new();
    let (mut started, mut ended) = (false, false);
    for attribute in attributes {
        if !attribute.path().is_ident("doc") {
            continue;
        }
        let syn::Meta::NameValue(named) = &attribute.meta else {
            continue;
        };
        let syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(text),
            ..
        }) = &named.value
        else {
            continue;
        };
        let (line, column) = place(attribute.pound_token.span);
        // Split, not `lines`: an empty `///` is one empty line, which
        // ends the first paragraph, where `lines` gives none.
        for (offset, written) in text.value().split('\n').enumerate() {
            let trimmed = written.trim_start();
            if trimmed.trim_end().is_empty() {
                ended |= started;
                continue;
            }
            started = true;
            if trimmed.starts_with(KEY) {
                statements.push(Statement {
                    line: line + offset,
                    column,
                    text: trimmed.trim_end().to_owned(),
                    first: !ended,
                });
            }
        }
    }
    statements
}

/// What is wrong with the statements of the function `name`, at `at`: each
/// place, and what is wrong there; nothing where it states its accuracy
/// once, in a form, in its first paragraph.
fn judged(name: &str, at: (usize, usize), statements: &[Statement]) -> Vec<Place> {
    let mut found = Vec::new();
    match statements {
        [] => found.push((
            at.0,
            at.1,
            format!(
                "{name} returns a number that may be rounded and states no accuracy; the first \
                 paragraph of its documentation holds one line {FORMS}"
            ),
        )),
        [_] => {}
        several => {
            let lines: Vec<String> = several
                .iter()
                .map(|statement| statement.line.to_string())
                .collect();
            found.push((
                at.0,
                at.1,
                format!(
                    "{name} states its accuracy {} times, on lines {}; one line states it",
                    several.len(),
                    lines.join(", ")
                ),
            ));
        }
    }
    for statement in statements {
        let stated = statement.text.strip_prefix(KEY).unwrap_or_default();
        if !stated.strip_prefix(' ').is_some_and(is_form) {
            found.push((
                statement.line,
                statement.column,
                format!(
                    "{name} states its accuracy as `{}`, which is none of the four forms {FORMS}, \
                     the first three followed by nothing or by their qualification after a space, \
                     `.`, `,`, `;` or `:`, the last by its reason",
                    statement.text
                ),
            ));
        }
        if !statement.first {
            found.push((
                statement.line,
                statement.column,
                format!(
                    "{name} states its accuracy after the first paragraph of its documentation; \
                     the line belongs in the first paragraph, which a reader sees first"
                ),
            ));
        }
    }
    found
}

/// Whether the type `returned` names `Self` or one of `types`, wherever in
/// it.
fn names_held(returned: &syn::Type, types: &BTreeSet<String>) -> bool {
    /// The reader of a type: whether a path's segment names one held.
    struct Naming<'a> {
        types: &'a BTreeSet<String>,
        found: bool,
    }
    impl<'ast> Visit<'ast> for Naming<'_> {
        fn visit_path_segment(&mut self, segment: &'ast syn::PathSegment) {
            let name = segment.ident.to_string();
            self.found |= name == "Self" || self.types.contains(&name);
            visit::visit_path_segment(self, segment);
        }
    }
    let mut naming = Naming {
        types,
        found: false,
    };
    naming.visit_type(returned);
    naming.found
}

/// The name of the type an `impl` is of, where it is a path's.
fn implemented(of: &syn::Type) -> Option<String> {
    match of {
        syn::Type::Path(path) if path.qself.is_none() => path
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string()),
        _ => None,
    }
}

/// The attributes of `item`, where it is a kind that may be a test's.
fn attributes(item: &syn::Item) -> &[syn::Attribute] {
    match item {
        syn::Item::Enum(item) => &item.attrs,
        syn::Item::Fn(item) => &item.attrs,
        syn::Item::Impl(item) => &item.attrs,
        syn::Item::Mod(item) => &item.attrs,
        syn::Item::Struct(item) => &item.attrs,
        syn::Item::Type(item) => &item.attrs,
        syn::Item::Union(item) => &item.attrs,
        _ => &[],
    }
}

/// The reader of a listed crate's Rust file: the listed types it defines,
/// and every function held that does not state its accuracy as it should.
struct Reader<'a> {
    /// The types the list names for the crate.
    types: &'a BTreeSet<String>,
    /// The listed types the file defines outside its tests.
    defined: BTreeSet<String>,
    /// What is wrong, and where.
    places: Vec<Place>,
    /// The functions held that state no bound, each with its place.
    unbounded: Vec<(String, (usize, usize))>,
}

impl Reader<'_> {
    /// The listed type `name` defined, where it is one.
    fn define(&mut self, name: &syn::Ident) {
        let name = name.to_string();
        if self.types.contains(&name) {
            self.defined.insert(name);
        }
    }
}

impl<'ast> Visit<'ast> for Reader<'_> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if !is_test(attributes(item)) {
            visit::visit_item(self, item);
        }
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        self.define(&item.ident);
        visit::visit_item_struct(self, item);
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        self.define(&item.ident);
        visit::visit_item_enum(self, item);
    }

    fn visit_item_union(&mut self, item: &'ast syn::ItemUnion) {
        self.define(&item.ident);
        visit::visit_item_union(self, item);
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        self.define(&item.ident);
        visit::visit_item_type(self, item);
    }

    fn visit_item_impl(&mut self, block: &'ast syn::ItemImpl) {
        let of = implemented(&block.self_ty).filter(|name| self.types.contains(name));
        if let (None, Some(of)) = (&block.trait_, of) {
            for item in &block.items {
                let syn::ImplItem::Fn(function) = item else {
                    continue;
                };
                let syn::ReturnType::Type(_, returned) = &function.sig.output else {
                    continue;
                };
                if is_test(&function.attrs) || !names_held(returned, self.types) {
                    continue;
                }
                let name = format!("{of}::{}", function.sig.ident);
                let at = place(function.sig.ident.span());
                let stated = statements(&function.attrs);
                if let [only] = stated.as_slice()
                    && only.text.starts_with(NO_BOUND)
                {
                    self.unbounded.push((name.clone(), at));
                }
                self.places.extend(judged(&name, at, &stated));
            }
        }
        visit::visit_item_impl(self, block);
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        if !is_test(&function.attrs) {
            visit::visit_impl_item_fn(self, function);
        }
    }
}

/// A row of the list: the line it is on, and the types it names.
type Row = (usize, BTreeSet<String>);

/// The columns of the list of the crates and types held: the crate's
/// directory, the names of its types held, separated by commas, and why,
/// which the rule does not read.
const LISTED: Form<3> = Form::new(["crate", "types", "why"]);

/// The columns of the list of the functions held that state no bound: the
/// crate's directory, the function, `<Type>::<function>`, and why, which
/// the rule does not read.
const UNBOUNDED_LISTED: Form<3> = Form::new(["crate", "function", "why"]);

/// The crates the list names, each with its row, and a finding for each
/// row it cannot read; or the finding that there is no list to read.
fn listed(tree: &Tree) -> Result<(BTreeMap<String, Row>, Vec<Finding>), Finding> {
    let whole = |message: String| Finding {
        path: LIST.to_owned(),
        line: 0,
        column: 0,
        rule: ID,
        message,
    };
    let bytes = tree.file(LIST).ok_or_else(|| {
        whole(
            "is no file of the tree, and every crate that returns rounded numbers is held to it: \
             restore the list"
                .to_owned(),
        )
    })?;
    let text = std::str::from_utf8(bytes)
        .map_err(|why| whole(format!("is no text the rule can read ({why})")))?;
    LISTED
        .declared(text)
        .map_err(|undeclared| whole(atomos_error::said(&undeclared)))?;
    let mut crates: BTreeMap<String, Row> = BTreeMap::new();
    let mut findings = Vec::new();
    for row in LISTED.rows(text) {
        let (line, read) = match row {
            Ok(Fields {
                line,
                values: [directory, types, _],
            }) => {
                let directory = directory.trim().trim_end_matches('/');
                let types: BTreeSet<String> = types
                    .split(',')
                    .map(|name| name.trim().to_owned())
                    .collect();
                let read = (!directory.is_empty() && !types.iter().any(String::is_empty))
                    .then(|| (directory.to_owned(), types));
                (line, read)
            }
            Err(Refused { line, .. }) => (line, None),
        };
        match read {
            Some((directory, types)) => crates
                .entry(directory)
                .or_insert_with(|| (line, BTreeSet::new()))
                .1
                .extend(types),
            None => findings.push(Finding {
                line,
                ..whole(
                    "is no row of the list: a crate's directory, a tab, the names of its \
                     types held, separated by commas, a tab, then why"
                        .to_owned(),
                )
            }),
        }
    }
    Ok((crates, findings))
}

/// Every function of the listed crates that does not state its accuracy as
/// it should, and every row of the list that names what does not exist.
fn check(tree: &Tree) -> Vec<Finding> {
    let (crates, mut findings) = match listed(tree) {
        Ok(listed) => listed,
        Err(unread) => return vec![unread],
    };
    let mut unlisted = match unbounded(tree) {
        Ok((rows, unread)) => {
            findings.extend(unread);
            rows
        }
        Err(unread) => return vec![unread],
    };
    let finding = |path: &str, (line, column, message): Place| Finding {
        path: path.to_owned(),
        line,
        column,
        rule: ID,
        message,
    };
    for (directory, (row, types)) in &crates {
        let source = format!("{directory}/src/");
        let mut defined = BTreeSet::new();
        let mut read_any = false;
        for (path, bytes) in tree.under(&[source.as_str()]) {
            read_any = true;
            if !is_rust(path) {
                continue;
            }
            match syntax::read(path, bytes, ID) {
                Err(unread) => findings.push(unread),
                Ok(file) => {
                    let mut reader = Reader {
                        types,
                        defined: BTreeSet::new(),
                        places: Vec::new(),
                        unbounded: Vec::new(),
                    };
                    reader.visit_file(&file);
                    defined.extend(reader.defined);
                    findings.extend(reader.places.into_iter().map(|place| finding(path, place)));
                    for (name, (line, column)) in reader.unbounded {
                        if unlisted
                            .remove(&(directory.clone(), name.clone()))
                            .is_none()
                        {
                            findings.push(finding(
                                path,
                                (
                                    line,
                                    column,
                                    format!(
                                        "{name} states no bound and is no row of {UNBOUNDED}: a \
                                         function that has had a bound keeps it, and a new one \
                                         enters the list with the block that writes it"
                                    ),
                                ),
                            ));
                        }
                    }
                }
            }
        }
        if !read_any {
            findings.push(finding(
                LIST,
                (
                    *row,
                    0,
                    format!(
                        "names the crate {directory}, which has no file under {source}; the list \
                         names crates that exist"
                    ),
                ),
            ));
            continue;
        }
        for missing in types.difference(&defined) {
            findings.push(finding(
                LIST,
                (
                    *row,
                    0,
                    format!(
                        "names the type {missing}, which {directory} defines nowhere outside its \
                         tests; the list names types that exist"
                    ),
                ),
            ));
        }
    }
    findings.extend(stale(unlisted));
    findings
}

/// The rows of the list of functions that state no bound, each by crate and
/// function, with its line.
type Unbounded = BTreeMap<(String, String), usize>;

/// A finding for each row left of the list once every function that states
/// no bound has taken its own: each names a function that states a bound
/// now, or none at all.
fn stale(unlisted: Unbounded) -> Vec<Finding> {
    unlisted
        .into_iter()
        .map(|((directory, name), row)| Finding {
            path: UNBOUNDED.to_owned(),
            line: row,
            column: 0,
            rule: ID,
            message: format!(
                "names {name} of {directory}, which states no `no bound` line there: the row \
                 goes, as the list only ever shrinks"
            ),
        })
        .collect()
}

/// The rows of the list of functions that state no bound, by crate and
/// function, each with its line; every line that is no row a finding. A
/// missing list holds no row: every function that states no bound is then
/// found, so the rule stays closed.
fn unbounded(tree: &Tree) -> Result<(Unbounded, Vec<Finding>), Finding> {
    let mut rows = Unbounded::new();
    let mut findings = Vec::new();
    let Some(bytes) = tree.file(UNBOUNDED) else {
        return Ok((rows, findings));
    };
    let at = |line: usize, message: String| Finding {
        path: UNBOUNDED.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    };
    let text = std::str::from_utf8(bytes)
        .map_err(|why| at(0, format!("is no text the rule can read ({why})")))?;
    UNBOUNDED_LISTED
        .declared(text)
        .map_err(|undeclared| at(0, atomos_error::said(&undeclared)))?;
    for row in UNBOUNDED_LISTED.rows(text) {
        match row {
            Ok(Fields {
                line,
                values: [directory, name, _],
            }) if name.contains("::") && !name.contains(char::is_whitespace) => {
                rows.insert(
                    (
                        directory.trim().trim_end_matches('/').to_owned(),
                        name.to_owned(),
                    ),
                    line,
                );
            }
            Ok(Fields { line, .. }) | Err(Refused { line, .. }) => findings.push(at(
                line,
                "is no row of the list: a crate's directory, a tab, `<Type>::<function>`, a tab, \
                 then why"
                    .to_owned(),
            )),
        }
    }
    Ok((rows, findings))
}

/// The list the cases name: one crate, two types.
const ALPHA: (&str, &str) = (
    LIST,
    "# kind: data\n# columns:\tcrate\ttypes\twhy\n# The cases' list.\n\
     crates/atomos-alpha\tFloat, Complex\tthe cases' numbers\n",
);

/// The two types the cases' crate defines.
const TYPES: &str = "pub struct Float(u32);\npub struct Complex(Float, Float);\n";

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every function of a listed type, whatever its visibility, that returns a number \
            which may be rounded states its accuracy, once, in the first paragraph of its \
            documentation",
    verifies: &["C-ACCURACY-2"],
    // Positive (decision 0279): it states what each function held carries,
    // a line of one of four forms, against the list of what is held.
    class: Class::Positive,
    set: Set::Lint,
    // The tree's: a type is listed in one file and its functions judged in another.
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a function held that states no accuracy",
            files: &[
                ALPHA,
                ("crates/atomos-alpha/src/types.rs", TYPES),
                (
                    "crates/atomos-alpha/src/float.rs",
                    "impl Float {\n    /// The sum.\n    pub fn add(&self, other: &Self) -> Self { \
                     Self(self.0) }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/float.rs",
                line: 3,
                says: "Float::add returns a number that may be rounded and states no accuracy",
            }]),
        },
        Breaker {
            name: "a function within the crate that states no accuracy",
            files: &[
                ALPHA,
                ("crates/atomos-alpha/src/types.rs", TYPES),
                (
                    "crates/atomos-alpha/src/float.rs",
                    "impl Float {\n    /// The sum.\n    pub(crate) fn add(&self, other: &Self) -> \
                     Self { Self(self.0) }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/float.rs",
                line: 3,
                says: "Float::add returns a number that may be rounded and states no accuracy; the first paragraph of its documentation holds one line `Accuracy: exact`, `Accuracy:",
            }]),
        },
        Breaker {
            name: "a private function that states no accuracy",
            files: &[
                ALPHA,
                ("crates/atomos-alpha/src/types.rs", TYPES),
                (
                    "crates/atomos-alpha/src/float.rs",
                    "impl Float {\n    /// The sum.\n    fn add(&self, other: &Self) -> Self { \
                     Self(self.0) }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/float.rs",
                line: 3,
                says: "Float::add returns a number that may be rounded and states no accuracy; the first paragraph of its documentation holds one line `Accuracy: exact`, `Accuracy:",
            }]),
        },
        Breaker {
            name: "a function returning a result of a tuple that states no accuracy",
            files: &[
                ALPHA,
                ("crates/atomos-alpha/src/types.rs", TYPES),
                (
                    "crates/atomos-alpha/src/float.rs",
                    "impl Float {\n    /// The root.\n    pub fn sqrt(&self) -> Result<(Float, \
                     Ordering), Error> { todo() }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/float.rs",
                line: 3,
                says: "Float::sqrt returns a number that may be rounded and states no accuracy",
            }]),
        },
        Breaker {
            name: "a statement twice",
            files: &[
                ALPHA,
                ("crates/atomos-alpha/src/types.rs", TYPES),
                (
                    "crates/atomos-alpha/src/float.rs",
                    "impl Float {\n    /// The sum.\n    /// Accuracy: exact\n    /// Accuracy: \
                     within 1 ulp\n    pub fn add(&self) -> Self { Self(self.0) }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/float.rs",
                line: 5,
                says: "states its accuracy 2 times, on lines 3, 4",
            }]),
        },
        Breaker {
            name: "a statement after the first paragraph",
            files: &[
                ALPHA,
                ("crates/atomos-alpha/src/types.rs", TYPES),
                (
                    "crates/atomos-alpha/src/float.rs",
                    "impl Float {\n    /// The sum.\n    ///\n    /// Accuracy: exact\n    pub fn \
                     add(&self) -> Self { Self(self.0) }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/float.rs",
                line: 4,
                says: "states its accuracy after the first paragraph of its documentation",
            }]),
        },
        Breaker {
            name: "a statement in no form",
            files: &[
                ALPHA,
                ("crates/atomos-alpha/src/types.rs", TYPES),
                (
                    "crates/atomos-alpha/src/float.rs",
                    "impl Float {\n    /// Pi.\n    /// Accuracy: approximately\n    pub const fn \
                     pi() -> Self { Self(1) }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/float.rs",
                line: 3,
                says: "which is none of the four forms",
            }]),
        },
        Breaker {
            name: "a bound without its number",
            files: &[
                ALPHA,
                ("crates/atomos-alpha/src/types.rs", TYPES),
                (
                    "crates/atomos-alpha/src/complex.rs",
                    "impl Complex {\n    /// The modulus.\n    /// Accuracy: within ulp\n    pub fn \
                     abs(&self) -> &Float { &self.0 }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/complex.rs",
                line: 3,
                says: "`Accuracy: within ulp`, which is none of the four forms",
            }]),
        },
        Breaker {
            name: "a function of no bound that is no row of its list",
            files: &[
                ALPHA,
                ("crates/atomos-alpha/src/types.rs", TYPES),
                (
                    "crates/atomos-alpha/src/float.rs",
                    "impl Float {\n    /// The sum.\n    /// Accuracy: no bound: each partial sum \
                     rounds.\n    pub fn sum(&self) -> Self { Self(0) }\n}\n",
                ),
                (
                    UNBOUNDED,
                    "# kind: data\n# columns:\tcrate\tfunction\twhy\n# None.\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/float.rs",
                line: 4,
                says: "Float::sum states no bound and is no row of",
            }]),
        },
        Breaker {
            name: "a row of the list of no bound whose function states a bound",
            files: &[
                ALPHA,
                ("crates/atomos-alpha/src/types.rs", TYPES),
                (
                    "crates/atomos-alpha/src/float.rs",
                    "impl Float {\n    /// The sum.\n    /// Accuracy: within 1 ulp: one rounding.\n\
                     \x20   pub fn sum(&self) -> Self { Self(0) }\n}\n",
                ),
                (
                    UNBOUNDED,
                    "# kind: data\n# columns:\tcrate\tfunction\twhy\n\
                     crates/atomos-alpha\tFloat::sum\teach partial sum rounds\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/accuracy-unbounded.tsv",
                line: 3,
                says: "names Float::sum of crates/atomos-alpha, which states no `no bound` line there: the row goes, as the list only ever shrinks",
            }]),
        },
        Breaker {
            name: "a row of the list of no bound that names no function",
            files: &[
                ALPHA,
                ("crates/atomos-alpha/src/types.rs", TYPES),
                (
                    UNBOUNDED,
                    "# kind: data\n# columns:\tcrate\tfunction\twhy\n\
                     crates/atomos-alpha\tsum\teach partial sum rounds\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/accuracy-unbounded.tsv",
                line: 3,
                says: "is no row of the list: a crate's directory, a tab, `<Type>::<function>`, a tab, then why",
            }]),
        },
        Breaker {
            name: "a list of no bound whose header declares other columns",
            files: &[
                ALPHA,
                ("crates/atomos-alpha/src/types.rs", TYPES),
                (
                    UNBOUNDED,
                    "# kind: data\n# columns:\tcrate\tname\twhy\n\
                     crates/atomos-alpha\tFloat::sum\teach partial sum rounds\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/accuracy-unbounded.tsv",
                line: 0,
                says: "declares the columns `crate name why`, where its reader reads `crate function why`",
            }]),
        },
        Breaker {
            name: "a list naming a crate that does not exist",
            files: &[(
                LIST,
                "# kind: data\n# columns:\tcrate\ttypes\twhy\ncrates/atomos-gone\tFloat\tits \
                 numbers\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/accuracy.tsv",
                line: 3,
                says: "names the crate crates/atomos-gone, which has no file under crates/atomos-gone/src/; the list names crates that exist",
            }]),
        },
        Breaker {
            name: "a list naming a type its crate does not define",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tcrate\ttypes\twhy\n\
                     crates/atomos-alpha\tFloat, Real\tits numbers\n",
                ),
                ("crates/atomos-alpha/src/types.rs", TYPES),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/accuracy.tsv",
                line: 3,
                says: "names the type Real, which crates/atomos-alpha defines nowhere outside its tests; the list names types that exist",
            }]),
        },
        Breaker {
            name: "a row of the list that names no type",
            files: &[(
                LIST,
                "# kind: data\n# columns:\tcrate\ttypes\twhy\ncrates/atomos-alpha\t\tits numbers\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/accuracy.tsv",
                line: 3,
                says: "is no row of the list: a crate's directory, a tab, the names of its types held, separated by commas, a tab, then why",
            }]),
        },
        Breaker {
            name: "a list whose header declares other columns",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tcrate\ttype\twhy\n\
                     crates/atomos-alpha\tFloat\tits numbers\n",
                ),
                ("crates/atomos-alpha/src/types.rs", TYPES),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/accuracy.tsv",
                line: 0,
                says: "declares the columns `crate type why`, where its reader reads `crate types why`",
            }]),
        },
        Breaker {
            name: "no list",
            files: &[("crates/atomos-alpha/src/types.rs", TYPES)],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/accuracy.tsv",
                line: 0,
                says: "is no file of the tree",
            }]),
        },
        Breaker {
            name: "a file of a listed crate that does not parse",
            files: &[
                ALPHA,
                ("crates/atomos-alpha/src/types.rs", TYPES),
                (
                    "crates/atomos-alpha/src/float.rs",
                    "impl Float { pub fn ( }",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/float.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "each form, stated once in the first paragraph, whatever the visibility, and \
                   the functions not held",
            files: &[
                ALPHA,
                ("crates/atomos-alpha/src/types.rs", TYPES),
                (
                    "crates/atomos-alpha/src/float.rs",
                    "impl Float {\n\
                     \x20   /// Zero.\n    /// Accuracy: exact.\n\
                     \x20   pub const fn zero() -> Self { Self(0) }\n\
                     \x20   /// The root.\n    /// Accuracy: correctly rounded (nearest, ties to \
                     even); the sign of zero kept.\n    ///\n    /// # Errors\n\
                     \x20   pub fn sqrt(&self) -> Result<(Float, Ordering), Error> { todo() }\n\
                     \x20   /// The reciprocal.\n    /// Accuracy: within 0.5 ulp: one division.\n\
                     \x20   pub fn recip(&self) -> Option<Self> { None }\n\
                     \x20   /// The sum.\n    /// Accuracy: no bound: each partial sum rounds.\n\
                     \x20   pub fn sum(&self) -> Self { Self(0) }\n\
                     \x20   /// Whether it is zero.\n    pub fn is_zero(&self) -> bool { true }\n\
                     \x20   /// Within the crate.\n    /// Accuracy: exact\n\
                     \x20   pub(crate) fn raw(&self) -> Self { Self(0) }\n\
                     \x20   /// Its own.\n    /// Accuracy: exact\n    fn own(&self) -> Self { Self(0) }\n\
                     \x20   #[cfg(test)]\n    pub fn sample() -> Self { Self(1) }\n\
                     }\n\
                     impl core::ops::Neg for Float { type Output = Self; fn neg(self) -> Self { \
                     self } }\n\
                     #[cfg(test)]\nimpl Float { pub fn planted() -> Self { Self(2) } }\n\
                     #[cfg(test)]\nmod tests { impl super::Float { pub fn other() -> Self { \
                     Self(3) } } }\n\
                     pub struct Other;\nimpl Other { pub fn new() -> Self { Self } }\n",
                ),
                (
                    "crates/atomos-alpha/src/complex.rs",
                    "impl Complex {\n    #[doc = \"The modulus.\"]\n    #[doc = \"Accuracy: \
                     within 1 ulp, as hypot rounds twice.\"]\n    pub fn abs(&self) -> &Float { \
                     &self.0 }\n}\n",
                ),
                ("crates/atomos-alpha/data/notes.txt", "pub fn f() -> Float"),
                (
                    UNBOUNDED,
                    "# kind: data\n# columns:\tcrate\tfunction\twhy\n\
                     # The functions of no bound.\n\n\
                     crates/atomos-alpha/\tFloat::sum\teach partial sum rounds\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "an empty list, and a crate it does not name",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tcrate\ttypes\twhy\n# Nothing held.\n",
                ),
                (
                    "crates/atomos-beta/src/lib.rs",
                    "pub struct Float;\nimpl Float { pub fn new() -> Self { Self } }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a union held, a constant beside its functions, and documentation no line is \
                   read from",
            files: &[
                (
                    LIST,
                    "# kind: data\n# columns:\tcrate\ttypes\twhy\ncrates/atomos-gamma\tReal\tits \
                     numbers\n",
                ),
                (
                    "crates/atomos-gamma/src/lib.rs",
                    "pub union Real { bits: u64, value: f64 }\n\
                     impl Real {\n\
                     \x20   pub const ZERO: Self = Self { bits: 0 };\n\
                     \x20   #[doc(hidden)]\n\
                     \x20   #[doc = include_str!(\"real.md\")]\n\
                     \x20   /// Accuracy: exact.\n\
                     \x20   pub fn zero() -> Self { Self { bits: 0 } }\n\
                     }\n",
                ),
            ],
            links: &[],
        },
    ]),
};

#[cfg(test)]
mod tests {
    use super::{ALPHA, LIST, RULE, TYPES, UNBOUNDED, is_form};
    use crate::Tree;

    /// What a finding says after the function's name where it states no
    /// accuracy.
    const NONE: &str = "returns a number that may be rounded and states no accuracy; the first \
                        paragraph of its documentation holds one line `Accuracy: exact`, \
                        `Accuracy: correctly rounded (nearest, ties to even)`, `Accuracy: \
                        within <n> ulp` or `Accuracy: no bound: <reason>` (C-ACCURACY-1)";

    /// The findings of the rule over `files`, each as the driver says it.
    fn said(files: &[(&str, &[u8])]) -> Vec<String> {
        let mut tree = Tree::new();
        for (path, bytes) in files {
            tree.insert(*path, *bytes);
        }
        (RULE.check)(&tree)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Verifies: §7 accuracy statement. Technique: syntax. Oracle: specification.
    /// Every production of the four forms and of what may follow them is
    /// read, and each mutated once is refused: a word, the parenthesis, the
    /// number, the unit, the character after it.
    #[test]
    fn a_statement_is_one_of_four_forms_and_its_qualification() {
        for form in [
            "exact",
            "exact.",
            "exact; an integer's sum",
            "exact: no rounding",
            "correctly rounded (nearest, ties to even)",
            "correctly rounded (nearest, ties to even), as MPFR rounds",
            "within 1 ulp",
            "within 0.5 ulp: one division",
            "within 12.25 ulp; three roundings",
            "within 2 ulp,",
            "within 2 ulp the reason",
            "no bound: a cancellation may cost any number of digits",
            "no bound: correctly rounded where the operands are exact, else two roundings",
        ] {
            assert!(is_form(form), "{form}");
        }
        for not in [
            "",
            "approximately",
            "Exact",
            "exactly",
            "exact-ish",
            "correctly rounded",
            "correctly rounded (nearest)",
            "correctly rounded (nearest, ties to even",
            "within ulp",
            "within 1ulp",
            "within 1 ulps",
            "within 1. ulp",
            "within .5 ulp",
            "within -1 ulp",
            "within 1 ulp!",
            "within one ulp",
            " exact",
            "no bound",
            "no bound.",
            "no bound:",
            "no bound:  ",
            "no bound; two roundings",
            "no bounds: two roundings",
        ] {
            assert!(!is_form(not), "{not}");
        }
    }

    /// Verifies: §7 accuracy statement. Technique: decision-table. Oracle: specification.
    /// Every rule of the table: a function is held, whatever its
    /// visibility -- `pub`, `pub(crate)` or private --, where it is of an
    /// inherent impl of a listed type outside the tests and names `Self` or
    /// a listed type in what it returns; held, it is found where its
    /// statement is missing, twice, after the first paragraph or in no
    /// form, and passes where it is once, in a form, in the first
    /// paragraph -- the whole of what is found stated.
    #[test]
    fn each_function_held_is_found_with_what_is_wrong() {
        let float = "impl Float {\n\
                     \x20   /// Missing.\n\
                     \x20   pub fn missing(&self) -> Self { Self(0) }\n\
                     \x20   /// Twice.\n    /// Accuracy: exact\n    /// Accuracy: within 1 ulp\n\
                     \x20   pub fn twice(&self) -> Option<Self> { None }\n\
                     \x20   /// Late.\n    ///\n    /// Accuracy: exact\n\
                     \x20   pub const fn late() -> Self { Self(0) }\n\
                     \x20   /// Unformed.\n    /// Accuracy: approximately\n\
                     \x20   pub fn unformed(&self) -> Result<(Float, Ordering), Error> { todo() }\n\
                     \x20   /// Stated.\n    /// Accuracy: within 2 ulp; two roundings.\n\
                     \x20   pub fn stated(&self) -> (Self, bool) { (Self(0), true) }\n\
                     \x20   /// A truth.\n    pub fn truth(&self) -> bool { true }\n\
                     \x20   /// The crate's.\n    pub(crate) fn inner(&self) -> Self { Self(0) }\n\
                     \x20   /// Its own.\n    fn own(&self) -> Option<Self> { None }\n\
                     \x20   #[cfg(test)]\n    pub fn planted() -> Self { Self(0) }\n\
                     \x20   /// Nothing returned.\n    pub fn clear(&mut self) {}\n\
                     }\n\
                     impl Clone for Float { fn clone(&self) -> Self { Self(self.0) } }\n";
        let complex = "impl Complex {\n\
                       \x20   /// The real part.\n\
                       \x20   pub fn real(&self) -> &Float { &self.0 }\n\
                       }\n";
        assert_eq!(
            said(&[
                (ALPHA.0, ALPHA.1.as_bytes()),
                ("crates/atomos-alpha/src/types.rs", TYPES.as_bytes()),
                ("crates/atomos-alpha/src/float.rs", float.as_bytes()),
                ("crates/atomos-alpha/src/complex.rs", complex.as_bytes()),
            ]),
            [
                format!("crates/atomos-alpha/src/complex.rs:3:12: Complex::real {NONE}"),
                format!("crates/atomos-alpha/src/float.rs:3:12: Float::missing {NONE}"),
                "crates/atomos-alpha/src/float.rs:7:12: Float::twice states its accuracy 2 \
                 times, on lines 5, 6; one line states it (C-ACCURACY-1)"
                    .to_owned(),
                "crates/atomos-alpha/src/float.rs:10:5: Float::late states its accuracy after \
                 the first paragraph of its documentation; the line belongs in the first \
                 paragraph, which a reader sees first (C-ACCURACY-1)"
                    .to_owned(),
                "crates/atomos-alpha/src/float.rs:13:5: Float::unformed states its accuracy as \
                 `Accuracy: approximately`, which is none of the four forms `Accuracy: exact`, \
                 `Accuracy: correctly rounded (nearest, ties to even)`, `Accuracy: within <n> \
                 ulp` or `Accuracy: no bound: <reason>`, the first three followed by nothing or \
                 by their qualification after a space, `.`, `,`, `;` or `:`, the last by its \
                 reason (C-ACCURACY-1)"
                    .to_owned(),
                format!("crates/atomos-alpha/src/float.rs:21:19: Float::inner {NONE}"),
                format!("crates/atomos-alpha/src/float.rs:23:8: Float::own {NONE}"),
            ]
        );
    }

    /// Verifies: §7 accuracy statement. Technique: partition. Oracle: specification.
    /// The list of the functions of no bound against what they state: a
    /// function of no bound missing from it, a row whose function states a
    /// bound, a row of another crate's function, a row in no form, a row
    /// without its reason, a list that is no text and one whose header
    /// declares other columns -- each said where it is -- and an absent
    /// list, which holds no row.
    #[test]
    fn the_list_of_no_bound_names_each_such_function_and_only_those() {
        let float = "impl Float {\n\
                     \x20   /// The sum.\n    /// Accuracy: no bound: each partial sum rounds.\n\
                     \x20   pub fn sum(&self) -> Self { Self(0) }\n\
                     \x20   /// The root.\n    /// Accuracy: within 1 ulp: one rounding.\n\
                     \x20   pub fn root(&self) -> Self { Self(0) }\n\
                     }\n";
        let list = "# kind: data\n# columns:\tcrate\tfunction\twhy\n# The list.\n\
                    crates/atomos-alpha\tFloat::root\ta reason\n\
                    crates/atomos-beta\tFloat::sum\ta reason\n\
                    crates/atomos-alpha\tsum\ta reason\ncrates/atomos-alpha\tFloat::sum\n";
        let rule = "(C-ACCURACY-1)";
        let missing = format!(
            "crates/atomos-alpha/src/float.rs:4:12: Float::sum states no bound and is no row of \
             {UNBOUNDED}: a function that has had a bound keeps it, and a new one enters the \
             list with the block that writes it {rule}"
        );
        assert_eq!(
            said(&[
                (ALPHA.0, ALPHA.1.as_bytes()),
                ("crates/atomos-alpha/src/types.rs", TYPES.as_bytes()),
                ("crates/atomos-alpha/src/float.rs", float.as_bytes()),
                (UNBOUNDED, list.as_bytes()),
            ]),
            [
                format!(
                    "{UNBOUNDED}:6:0: is no row of the list: a crate's directory, a tab, \
                     `<Type>::<function>`, a tab, then why {rule}"
                ),
                format!(
                    "{UNBOUNDED}:7:0: is no row of the list: a crate's directory, a tab, \
                     `<Type>::<function>`, a tab, then why {rule}"
                ),
                missing.clone(),
                format!(
                    "{UNBOUNDED}:4:0: names Float::root of crates/atomos-alpha, which states no \
                     `no bound` line there: the row goes, as the list only ever shrinks {rule}"
                ),
                format!(
                    "{UNBOUNDED}:5:0: names Float::sum of crates/atomos-beta, which states no \
                     `no bound` line there: the row goes, as the list only ever shrinks {rule}"
                ),
            ]
        );
        assert_eq!(
            said(&[
                (ALPHA.0, ALPHA.1.as_bytes()),
                ("crates/atomos-alpha/src/types.rs", TYPES.as_bytes()),
                (
                    UNBOUNDED,
                    b"# kind: data\n# columns:\tcrate\tname\twhy\ncrates/atomos-alpha\tFloat::sum\t\
                      a reason\n"
                ),
            ]),
            [format!(
                "{UNBOUNDED}:0:0: declares the columns `crate name why`, where its reader reads \
                 `crate function why` {rule}"
            )]
        );
        assert_eq!(
            said(&[
                (ALPHA.0, ALPHA.1.as_bytes()),
                ("crates/atomos-alpha/src/types.rs", TYPES.as_bytes()),
                ("crates/atomos-alpha/src/float.rs", float.as_bytes()),
            ]),
            [missing]
        );
        assert_eq!(
            said(&[
                (ALPHA.0, ALPHA.1.as_bytes()),
                ("crates/atomos-alpha/src/types.rs", TYPES.as_bytes()),
                (UNBOUNDED, &[0xff, 0xfe]),
            ]),
            [format!(
                "{UNBOUNDED}:0:0: is no text the rule can read (invalid utf-8 sequence of 1 bytes \
                 from index 0) {rule}"
            )]
        );
    }

    /// Verifies: §7 accuracy statement. Technique: partition. Oracle: specification.
    /// Each class of the list: absent, no text, a row in no form, a crate
    /// that does not exist, a type its crate does not define but in its
    /// tests, a crate named on two rows -- each said at its row -- a list
    /// of what exists, which is found nowhere, and the same list without
    /// the header that declares its columns, found at the list.
    #[test]
    fn the_list_names_crates_and_types_that_exist() {
        assert_eq!(
            said(&[("crates/atomos-alpha/src/types.rs", TYPES.as_bytes())]),
            [format!(
                "{LIST}:0:0: is no file of the tree, and every crate that returns rounded \
                 numbers is held to it: restore the list (C-ACCURACY-1)"
            )]
        );
        assert_eq!(
            said(&[(LIST, &[0xff, 0xfe])]),
            [format!(
                "{LIST}:0:0: is no text the rule can read (invalid utf-8 sequence of 1 bytes \
                 from index 0) (C-ACCURACY-1)"
            )]
        );
        let list = "# kind: data\n# columns:\tcrate\ttypes\twhy\n# A list.\n\n\
                    crates/atomos-alpha\tFloat, Real\tits numbers\n\
                    crates/atomos-gone\tFloat\tits numbers\n\
                    crates/atomos-alpha\n\tFloat\tits numbers\n\
                    crates/atomos-alpha/\tComplex,\tits numbers\n\
                    crates/atomos-alpha\tComplex\tits numbers\n";
        let types = "pub struct Float(u32);\n#[cfg(test)]\npub struct Real;\n\
                     #[cfg(test)]\nmod tests { pub struct Complex; }\n";
        let row = |line: usize, said: &str| format!("{LIST}:{line}:0: {said} (C-ACCURACY-1)");
        let unread = "is no row of the list: a crate's directory, a tab, the names of its \
                      types held, separated by commas, a tab, then why";
        assert_eq!(
            said(&[
                (LIST, list.as_bytes()),
                ("crates/atomos-alpha/src/types.rs", types.as_bytes()),
                ("crates/atomos-alpha/src/notes.txt", b"pub struct Complex;"),
                ("crates/atomos-gone/data/notes.txt", b"a crate without src/"),
            ]),
            [
                row(7, unread),
                row(8, unread),
                row(9, unread),
                row(
                    5,
                    "names the type Complex, which crates/atomos-alpha defines nowhere outside \
                     its tests; the list names types that exist"
                ),
                row(
                    5,
                    "names the type Real, which crates/atomos-alpha defines nowhere outside its \
                     tests; the list names types that exist"
                ),
                row(
                    6,
                    "names the crate crates/atomos-gone, which has no file under \
                     crates/atomos-gone/src/; the list names crates that exist"
                ),
            ]
        );
        assert_eq!(
            said(&[
                (
                    LIST,
                    b"# kind: data\n# columns:\tcrate\ttypes\twhy\ncrates/atomos-alpha\tFloat\tits \
                      numbers\n"
                ),
                ("crates/atomos-alpha/src/types.rs", b"pub type Float = u32;"),
            ]),
            Vec::<String>::new()
        );
        assert_eq!(
            said(&[
                (LIST, b"crates/atomos-alpha\tFloat\tits numbers\n"),
                ("crates/atomos-alpha/src/types.rs", b"pub type Float = u32;"),
            ]),
            [row(
                0,
                "line 0 declares no kind: write `# kind: data` (each row a fact a rule needs, \
                 with why) or `# kind: exceptions` (each row a breach: a debt or the owner's \
                 grant) before its first row, with `# columns:` beside it, and in its prose why \
                 (CONTRIBUTING \u{a7}10); line 0 declares no columns: write `# columns:` and its \
                 rows' columns, a tab before each -- a name, `#<unit>` for a figure, `[key:]` for \
                 one a row may have, and `why` -- before its first row, as \
                 `# columns:<TAB>path<TAB>why` (CONTRIBUTING \u{a7}10)"
            )]
        );
    }
}
