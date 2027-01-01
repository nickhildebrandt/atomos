// SPDX-License-Identifier: Apache-2.0

//! §3: the ways to start a program that the owner table's refusals cannot
//! reach.
//!
//! The owner table (`ci/owners.tsv`, §7a rule 17) has Clippy refuse every
//! function that starts a program -- the standard library's `Command`, the
//! C library's starters, atomos-syscall's own -- by its resolved path,
//! wherever it is not granted. Two ways have no path a refusal can name,
//! and this rule finds them, in every Rust file under `crates/` and
//! `fuzz/`; a third, a transient unit asked of the service manager, is the
//! positive set of C-PROCESS-3 ([`crate::transient`]):
//!
//! - **A system call's number.** `syscall` handed the number of `execve`,
//!   `execveat`, `fork`, `vfork`, `clone` or `clone3` -- by the C library's
//!   name `SYS_execve`, the kernel's `__NR_execve`, or as x86-64's number
//!   itself, the one target (Q-600) -- starts a program, or makes the
//!   process one becomes, past every row of the C library's functions. No
//!   code hands one, a test's neither: the starters are the table's
//!   functions alone. A number named to filter it, as the seccomp filter
//!   names `__NR_execve`, starts nothing and is passed.
//! - **A starter declared again.** An `extern` block that declares `execve`,
//!   `fork` or another of the C library's starters -- by its name or by its
//!   `link_name`, under a `cfg_attr` too -- calls it past the row that
//!   refuses `libc::execve`. No code declares one, a test's neither.
//!
//! The one declaration it grants is atomos-syscall's raw module's of glibc's
//! `pidfd_spawn`, which the `libc` crate does not declare, for the primitive
//! the owner table grants. A raw identifier is read as the compiler reads
//! it, `r#fork` as `fork`.
//! This rule's own file names each as the data it looks for, and is passed.
//!
//! What it cannot see, said: a name assembled by `concat!` or a macro's
//! variable, an escape inside a literal of a macro's tokens, and a number
//! computed rather than written.
//!
//! A security invariant (decision 0259 §14, measurement 0182): the absence
//! is the requirement itself, the property of §3, held over every spelling
//! in the code.

use proc_macro2::{Delimiter, Ident, TokenStream, TokenTree};
use syn::ext::IdentExt as _;
use syn::visit::Visit;

use crate::syntax::{self, is_rust};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-PROCESS-2";

/// This rule's own file, which names what it looks for as its data and its
/// cases' text, and starts nothing.
const THIS_FILE: &str = "crates/atomos-conformance/src/starters.rs";

/// The names of the numbers of the system calls that start a program or
/// make the process one becomes, as the C library and the kernel name them.
const NUMBERS: [&str; 12] = [
    "SYS_execve",
    "SYS_execveat",
    "SYS_fork",
    "SYS_vfork",
    "SYS_clone",
    "SYS_clone3",
    "__NR_execve",
    "__NR_execveat",
    "__NR_fork",
    "__NR_vfork",
    "__NR_clone",
    "__NR_clone3",
];

/// Those system calls' numbers on x86-64: `execve`, `execveat`, `fork`,
/// `vfork`, `clone` and `clone3`.
const X86_64: [u64; 6] = [59, 322, 57, 58, 56, 435];

/// The C library's functions that start a program or make the process one
/// becomes: the owner table's rows of `libc::`, and those the crate does
/// not export but the C library does.
const STARTERS: [&str; 24] = [
    "system",
    "popen",
    "execv",
    "execve",
    "execveat",
    "execvp",
    "execvpe",
    "execl",
    "execle",
    "execlp",
    "fexecve",
    "posix_spawn",
    "posix_spawnp",
    "fork",
    "vfork",
    "clone",
    "clone3",
    "forkpty",
    "pidfd_spawn",
    "pidfd_spawnp",
    "_Fork",
    "__fork",
    "__vfork",
    "__clone",
];

/// The one declaration of a starter the rule grants: atomos-syscall's raw
/// module declares glibc's `pidfd_spawn`, which the `libc` crate does not,
/// for the primitive the owner table grants (\u{a7}3's clause for the
/// helpers, decision 0139).
const DECLARED: (&str, &str) = ("crates/atomos-syscall/src/raw/spawn.rs", "pidfd_spawn");

/// Every Rust file under `crates/` and `fuzz/`.
const PLACES: &[&str] = &["crates/", "fuzz/"];

/// What a place starts a program by.
enum Way {
    /// A system call's number, handed to `syscall`.
    Number(String),
    /// A starter of the C library's, declared.
    Declared(String),
}

/// The places of one file that start a program a way the table cannot
/// refuse.
#[derive(Default)]
struct Started {
    /// Each place: its line, its column and its way.
    places: Vec<(usize, usize, Way)>,
}

impl Started {
    /// The place of `span` noted, by `way`.
    fn note(&mut self, span: proc_macro2::Span, way: Way) {
        let (line, column) = syntax::place(span);
        self.places.push((line, column, way));
    }

    /// Every token of `tokens` that hands `syscall` a starter's number,
    /// noted: the first argument of `syscall`, at any depth.
    fn tokens(&mut self, tokens: TokenStream) {
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        for (index, token) in trees.iter().enumerate() {
            if let TokenTree::Group(group) = token {
                let called = group.delimiter() == Delimiter::Parenthesis
                    && matches!(
                        index.checked_sub(1).and_then(|before| trees.get(before)),
                        Some(TokenTree::Ident(word)) if word.unraw() == "syscall"
                    );
                if called {
                    let first = group.stream().into_iter().take_while(
                        |token| !matches!(token, TokenTree::Punct(comma) if comma.as_char() == ','),
                    );
                    self.number(first.collect());
                }
                self.tokens(group.stream());
            }
        }
    }

    /// `tokens`, what `syscall` is handed first, noted where it is a
    /// starter's number: its name, or x86-64's number written out.
    fn number(&mut self, tokens: TokenStream) {
        for token in tokens {
            match token {
                TokenTree::Group(group) => self.number(group.stream()),
                TokenTree::Ident(word) => {
                    if let Some(number) = named_number(&word) {
                        self.note(word.span(), Way::Number(number.to_owned()));
                    }
                }
                TokenTree::Literal(literal) => {
                    if let syn::Lit::Int(written) = syn::Lit::new(literal.clone())
                        && is_written_number(&written)
                    {
                        self.note(literal.span(), Way::Number(written.to_string()));
                    }
                }
                TokenTree::Punct(_) => {}
            }
        }
    }
}

/// The starter's number `word` names, read as the compiler reads it.
fn named_number(word: &Ident) -> Option<&'static str> {
    let word = word.unraw();
    NUMBERS.into_iter().find(|number| word == number)
}

/// Whether `written` is a starter's number on x86-64.
fn is_written_number(written: &syn::LitInt) -> bool {
    written
        .base10_parse::<u64>()
        .is_ok_and(|value| X86_64.contains(&value))
}

/// The starters' numbers in what a call of `syscall` is handed first.
#[derive(Default)]
struct Handed {
    /// Each place: its line, its column and its number.
    places: Vec<(usize, usize, Way)>,
}

impl<'ast> Visit<'ast> for Handed {
    fn visit_ident(&mut self, word: &'ast Ident) {
        if let Some(number) = named_number(word) {
            let (line, column) = syntax::place(word.span());
            self.places
                .push((line, column, Way::Number(number.to_owned())));
        }
    }

    fn visit_lit_int(&mut self, written: &'ast syn::LitInt) {
        if is_written_number(written) {
            let (line, column) = syntax::place(written.span());
            self.places
                .push((line, column, Way::Number(written.to_string())));
        }
    }
}

/// The name a foreign function links to by `attributes`' `link_name`,
/// where one is given -- under a `cfg_attr` too.
fn link_name(attributes: &[syn::Attribute]) -> Option<String> {
    attributes.iter().find_map(|attribute| {
        let syn::Meta::List(list) = &attribute.meta else {
            return named(attribute.meta.require_name_value().ok()?);
        };
        linked(list.tokens.clone())
    })
}

/// The name `pair`, a `link_name = "..."`, gives.
fn named(pair: &syn::MetaNameValue) -> Option<String> {
    if let syn::Expr::Lit(syn::ExprLit {
        lit: syn::Lit::Str(name),
        ..
    }) = &pair.value
        && pair.path.is_ident("link_name")
    {
        Some(name.value())
    } else {
        None
    }
}

/// The name a `link_name = "..."` among `tokens` gives, at any depth.
fn linked(tokens: TokenStream) -> Option<String> {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    trees
        .iter()
        .enumerate()
        .find_map(|(index, token)| match token {
            TokenTree::Group(group) => linked(group.stream()),
            TokenTree::Ident(word) if word.unraw() == "link_name" => {
                match (trees.get(index + 1), trees.get(index + 2)) {
                    (Some(TokenTree::Punct(equals)), Some(TokenTree::Literal(name)))
                        if equals.as_char() == '=' =>
                    {
                        match syn::Lit::new(name.clone()) {
                            syn::Lit::Str(name) => Some(name.value()),
                            _ => None,
                        }
                    }
                    _ => None,
                }
            }
            _ => None,
        })
}

impl<'ast> Visit<'ast> for Started {
    // An attribute -- a doc comment among them -- names nothing the code
    // asks for; a foreign function's `link_name` is read where it is.
    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}

    fn visit_foreign_item_fn(&mut self, item: &'ast syn::ForeignItemFn) {
        let linked = link_name(&item.attrs).unwrap_or_else(|| item.sig.ident.unraw().to_string());
        if STARTERS.contains(&linked.as_str()) {
            self.note(item.sig.ident.span(), Way::Declared(linked));
        }
        syn::visit::visit_foreign_item_fn(self, item);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(function) = &*call.func
            && function
                .path
                .segments
                .last()
                .is_some_and(|last| last.ident.unraw() == "syscall")
            && let Some(first) = call.args.first()
        {
            let mut handed = Handed::default();
            handed.visit_expr(first);
            self.places.extend(handed.places);
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.visit_path(&mac.path);
        self.tokens(mac.tokens.clone());
    }
}

/// Every place under `crates/` and `fuzz/` that starts a program a way the
/// owner table cannot refuse.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(PLACES) {
        if path == THIS_FILE || !is_rust(path) {
            continue;
        }
        let file = match syntax::read(path, bytes, ID) {
            Ok(file) => file,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let mut started = Started::default();
        started.visit_file(&file);
        findings.extend(
            started
                .places
                .into_iter()
                .filter(|(_, _, way)| {
                    !matches!(way, Way::Declared(name) if (path, name.as_str()) == DECLARED)
                })
                .map(|(line, column, way)| Finding {
                    path: path.to_owned(),
                    line,
                    column,
                    rule: ID,
                    message: said(&way),
                }),
        );
    }
    findings
}

/// What a finding of `way` says.
fn said(way: &Way) -> String {
    match way {
        Way::Number(number) => format!(
            "hands syscall {number}, the number of a system call that starts a program or \
             makes the process one becomes, past every row of ci/owners.tsv: start it through \
             the table's granted functions"
        ),
        Way::Declared(name) => format!(
            "declares the C library's {name} itself, past the row of ci/owners.tsv that \
             refuses it: start it through the table's granted functions"
        ),
    }
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "no code starts a program a way ci/owners.tsv cannot refuse: a starter's \
            system-call number, or a starter of the C library's declared again",
    verifies: &["REQ-CI-61"],
    // A security invariant (measurement 0182): no other way to have a
    // program started, the property of §3 itself.
    class: Class::Security,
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
            name: "a file of a crate's code that no Rust can read",
            files: &[("crates/atomos-alpha/src/lib.rs", "fn f( {\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-alpha/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a starter's system-call number handed to syscall, in code, in a macro and in \
                   a test, by name, by raw name and written out",
            files: &[
                (
                    "crates/atomos-syscall/src/raw/spawn.rs",
                    "fn f() { unsafe { libc::syscall(libc::SYS_clone3, 0, 0) }; }\n",
                ),
                (
                    "crates/atomos-alpha/tests/start.rs",
                    "#[test]\nfn started() { m!(syscall(59, 0)); unsafe { syscall(r#__NR_execve) }; }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/tests/start.rs",
                    line: 2,
                    says: "hands syscall 59, the number of a system call",
                },
                Expected {
                    path: "crates/atomos-alpha/tests/start.rs",
                    line: 2,
                    says: "hands syscall __NR_execve, the number of a system call",
                },
                Expected {
                    path: "crates/atomos-syscall/src/raw/spawn.rs",
                    line: 1,
                    says: "hands syscall SYS_clone3, the number of a system call",
                },
            ]),
        },
        Breaker {
            name: "a starter of the C library's declared again, by its name, its raw name and its \
                   link name, under a cfg_attr too",
            files: &[(
                "crates/atomos-graphics/src/raw/mod.rs",
                "unsafe extern \"C\" {\n    fn execve(path: *const u8) -> i32;\n    #[link_name = \"fork\"]\n    fn copy() -> i32;\n    #[cfg_attr(all(), link_name = \"_Fork\")]\n    fn other() -> i32;\n    fn r#clone3() -> i32;\n}\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-graphics/src/raw/mod.rs",
                    line: 2,
                    says: "declares the C library's execve itself",
                },
                Expected {
                    path: "crates/atomos-graphics/src/raw/mod.rs",
                    line: 4,
                    says: "declares the C library's fork itself",
                },
                Expected {
                    path: "crates/atomos-graphics/src/raw/mod.rs",
                    line: 6,
                    says: "declares the C library's _Fork itself",
                },
                Expected {
                    path: "crates/atomos-graphics/src/raw/mod.rs",
                    line: 7,
                    says: "declares the C library's clone3 itself",
                },
            ]),
        },
        Breaker {
            name: "x86-64's number written out in code, and a starter's name in a macro",
            files: &[(
                "crates/atomos-alpha/src/start.rs",
                "fn f() { unsafe { libc::syscall(435) }; m!(syscall(libc::SYS_fork, 0)); }\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-alpha/src/start.rs",
                    line: 1,
                    says: "hands syscall 435, the number of a system call",
                },
                Expected {
                    path: "crates/atomos-alpha/src/start.rs",
                    line: 1,
                    says: "hands syscall SYS_fork, the number of a system call",
                },
            ]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "doc comments, other system calls and foreign functions, a number named to filter \
               it, the one granted declaration, and this rule's data",
        files: &[
            (
                "crates/atomos-syscall/src/raw/mod.rs",
                "fn pid() { unsafe { libc::syscall(libc::SYS_getpid) }; unsafe { libc::syscall(39, 0) }; m!(syscall((39), 0)); m!(syscall(libc::SYS_getpid)); other(1); (pick)(2); unsafe { syscall() }; }\nconst FILTERED: [(&str, i64); 1] = [(\"execve\", kernel::__NR_execve)];\nunsafe extern \"C\" {\n    fn caseval(text: *const u8) -> *const u8;\n    #[link_name = \"getpid\"]\n    fn pid_of() -> i32;\n    #[cfg_attr(all(), link_name = \"getppid\")]\n    fn parent() -> i32;\n    #[doc = \"A function.\"]\n    fn documented() -> i32;\n    #[cfg_attr(all(), link_name)]\n    fn bare() -> i32;\n    #[cfg_attr(all(), link_name = 3)]\n    fn numbered() -> i32;\n}\n",
            ),
            ("crates/atomos-alpha/README.md", "SYS_execve\n"),
            (
                "crates/atomos-syscall/src/raw/spawn.rs",
                "unsafe extern \"C\" {\n    fn pidfd_spawn(pidfd: *mut i32) -> i32;\n}\n",
            ),
            (
                "crates/atomos-conformance/src/starters.rs",
                "const N: &str = \"SYS_execve\";\n",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::RULE;
    use crate::Tree;

    /// The places the rule finds in `files`, each `path:line:column`.
    fn found(files: &[(&str, &str)]) -> Vec<String> {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        (RULE.check)(&tree)
            .into_iter()
            .map(|finding| format!("{}:{}:{}", finding.path, finding.line, finding.column))
            .collect()
    }

    /// Verifies: REQ-CI-61. Technique: partition. Oracle: specification.
    /// A starter's system-call number handed to `syscall` is found wherever
    /// it is handed, in a raw module, in a macro's tokens and in a test
    /// alike, by its name, its raw name or written out; and a starter
    /// declared again by its name, its raw name or its `link_name`, under a
    /// `cfg_attr` too, each said with what it names.
    #[test]
    fn each_starter_past_the_table_is_found_where_it_is_named() {
        assert_eq!(
            found(RULE.breakers.all()[1].files),
            [
                "crates/atomos-alpha/tests/start.rs:2:27",
                "crates/atomos-alpha/tests/start.rs:2:53",
                "crates/atomos-syscall/src/raw/spawn.rs:1:39",
            ]
        );
        let declared = (RULE.check)(&RULE.breakers.all()[2].tree());
        let said: Vec<String> = declared
            .iter()
            .map(|finding| format!("{}:{} {}", finding.line, finding.column, finding.message))
            .collect();
        assert_eq!(said.len(), 4, "{said:?}");
        assert!(
            said[0].starts_with("2:8 declares the C library's execve"),
            "{said:?}"
        );
        assert!(
            said[1].starts_with("4:8 declares the C library's fork"),
            "{said:?}"
        );
        assert!(
            said[2].starts_with("6:8 declares the C library's _Fork"),
            "{said:?}"
        );
        assert!(
            said[3].starts_with("7:8 declares the C library's clone3"),
            "{said:?}"
        );
        assert_eq!(
            found(RULE.breakers.all()[3].files),
            [
                "crates/atomos-alpha/src/start.rs:1:33",
                "crates/atomos-alpha/src/start.rs:1:58",
            ]
        );
        assert_eq!(found(RULE.passers.all()[0].files), Vec::<String>::new());
        let unread = (RULE.check)(&RULE.breakers.all()[0].tree());
        assert_eq!(unread.len(), 1);
        assert!(unread[0].message.starts_with("is no Rust"), "{unread:?}");
        let numbered = (RULE.check)(&RULE.breakers.all()[1].tree());
        assert!(
            numbered[0]
                .message
                .starts_with("hands syscall 59, the number"),
            "{numbered:?}"
        );
    }
}
